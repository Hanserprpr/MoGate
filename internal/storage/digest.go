package storage

// Record the local calendar day across restarts. Failed sends release the
// reservation for the next tick within the scheduled hour.
func (s *Store) ClaimDigest(day string) (bool, error) {
	result, err := s.db.Exec(`INSERT INTO system_settings(id,data) VALUES('digest_day',?)
	ON CONFLICT(id) DO UPDATE SET data=excluded.data WHERE data<excluded.data`, day)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (s *Store) ReleaseDigest(day string) error {
	_, err := s.db.Exec("DELETE FROM system_settings WHERE id='digest_day' AND data=?", day)
	return err
}
