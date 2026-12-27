package api

import (
	"context"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"mogate/internal/engine/feeds"
	"mogate/internal/model"
	"mogate/internal/storage"
)

func (s *Server) loadFeeds() error {
	all, err := s.Store.Feeds(true)
	if err != nil {
		return err
	}
	return s.applyFeeds(all, func() error { return nil })
}

func (s *Server) applyFeeds(all []feeds.Feed, save func() error) error {
	rules, err := feeds.Rules(all)
	if err != nil {
		return bad(err.Error())
	}
	publish, err := s.pipeline.PrepareFeeds(rules)
	if err != nil {
		return err
	}
	if err = save(); err != nil {
		return err
	}
	publish()
	return nil
}

func feedIndex(all []feeds.Feed, id string) int {
	return slices.IndexFunc(all, func(v feeds.Feed) bool { return v.ID == id })
}

func (s *Server) feeds(r *http.Request) (any, error) {
	id := r.PathValue("id")
	if r.Method == "GET" {
		return items(s.Store.Feeds(false))
	}
	if id != "" && r.Method == "POST" {
		return s.syncFeed(r.Context(), id, false)
	}

	s.write.Lock()
	defer s.write.Unlock()
	all, err := s.Store.Feeds(true)
	if err != nil {
		return nil, err
	}
	i := feedIndex(all, id)
	if id != "" && i < 0 {
		return nil, storage.ErrNotFound
	}
	if r.Method == "DELETE" {
		all = slices.Delete(all, i, i+1)
		return struct{}{}, s.applyFeeds(all, func() error { return s.Store.DeleteFeed(id) })
	}
	v := feeds.Feed{Config: feeds.Config{Enabled: true, IntervalHours: 6}, ID: model.NewID("feed")}
	if i >= 0 {
		v = all[i]
	}
	if err := decode(r, &v.Config); err != nil {
		return nil, err
	}
	v.Name = strings.TrimSpace(v.Name)
	if err := v.Validate(); err != nil {
		return nil, bad(err.Error())
	}
	if i < 0 {
		all = append(all, v)
	} else {
		if v.URL != all[i].URL {
			v = feeds.Feed{Config: v.Config, ID: id}
		}
		all[i] = v
	}
	return v, s.applyFeeds(all, func() error { return s.Store.SaveFeed(v) })
}

func due(v feeds.Feed, now time.Time) bool {
	last, _ := time.Parse(time.RFC3339, v.LastSync)
	return v.Enabled && !now.Before(last.Add(time.Duration(v.IntervalHours)*time.Hour))
}

// At most one download is active, independent of the number of control plane
// callers. Policy edits remain available while waiting for the source.
func (s *Server) syncFeed(ctx context.Context, id string, scheduled bool) (any, error) {
	if !s.feedSync.CompareAndSwap(false, true) {
		return nil, &clientError{409, "feed sync in progress"}
	}
	defer s.feedSync.Store(false)
	meta, err := s.Store.Feeds(false)
	if err != nil {
		return nil, err
	}
	i := feedIndex(meta, id)
	if i < 0 {
		return nil, storage.ErrNotFound
	}
	old := meta[i]
	if scheduled && !due(old, time.Now()) {
		return nil, nil
	}
	entries, fetchErr := feeds.Fetch(ctx, s.patchClient.Transport, old.URL)
	s.write.Lock()
	defer s.write.Unlock()
	all, err := s.Store.Feeds(true)
	if err != nil {
		return nil, err
	}
	i = feedIndex(all, id)
	if i < 0 || all[i].Config != old.Config {
		return nil, &clientError{409, "feed changed during sync"}
	}
	v := all[i]
	if fetchErr == nil {
		v.Entries, v.EntryCount, v.LastSync, v.LastError = entries, len(entries), time.Now().UTC().Format(time.RFC3339), ""
		all[i] = v
		err = s.applyFeeds(all, func() error { return s.Store.SaveFeed(v) })
		if err == nil {
			return v, nil
		}
		if _, ok := err.(*clientError); !ok {
			return nil, err
		}
		fetchErr = err
	}
	// A failed sync records only a sanitized error. The previous snapshot
	// remains live and is also the snapshot restored after restart.
	if err = s.Store.SetFeedError(id, fetchErr.Error()); err != nil {
		return nil, err
	}
	return nil, &clientError{502, fetchErr.Error()}
}

func (s *Server) watchFeeds() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.Store.Closing():
			return
		case now := <-ticker.C:
			all, err := s.Store.Feeds(false)
			if err != nil {
				log.Printf("list IP feeds: %v", err)
				continue
			}
			for _, v := range all {
				select {
				case <-s.Store.Closing():
					return
				default:
				}
				if due(v, now) {
					if _, err = s.syncFeed(context.Background(), v.ID, true); err != nil {
						log.Printf("refresh IP feed %s: %v", v.ID, err)
					}
				}
			}
		}
	}
}
