package waitingroom

import (
	"crypto/rand"
	"fmt"
	"net/http"

	"mogate/internal/model"
	"mogate/internal/visitor"
)

func render(w http.ResponseWriter, req *http.Request, c model.WaitingRoomConfig, s status, site, pageTheme string) {
	nonce := rand.Text()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; style-src 'nonce-"+nonce+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
	w.WriteHeader(http.StatusOK)
	ahead, eta := "等候室已满", "正在重试…"
	if s.Position != 0 {
		ahead = fmt.Sprintf("前方还有 %d 人", max(0, s.Position-1))
		eta = fmt.Sprintf("预计等待 %d 秒", s.EstimatedWaitSec)
	}
	if site == "" {
		site = req.Host
	}
	page.Execute(w, struct {
		visitor.Page
		Ahead, ETA string
		CanReload  bool
	}{
		Page:  visitor.Page{Theme: pageTheme, Site: site, Nonce: nonce, Badge: "WAITING ROOM · 自动排队中", Title: c.CustomTitle, Subtitle: c.CustomSubtitle},
		Ahead: ahead, ETA: eta, CanReload: req.Method == http.MethodGet,
	})
}

var page = visitor.New("waiting", `<noscript>请启用 JavaScript 和 Cookie 后刷新页面。</noscript>
<script nonce="{{.Nonce}}">
const ahead=document.getElementById('ahead'),eta=document.getElementById('eta');
async function poll(){
 try{
  const res=await fetch('/__mogate_wr/status',{cache:'no-store'});
  if(!res.ok)throw Error();
  const s=await res.json();
  if(s.admitted||s.position===0){
   if({{.CanReload}}){location.reload();return}
   ahead.textContent=s.admitted?'已获准访问':'排队已结束';
   eta.textContent='请返回原页面重新提交';return
  }
  ahead.textContent='前方还有 '+(s.position-1)+' 人';
  eta.textContent='预计等待 '+s.estimated_wait_sec+' 秒';
 }catch{eta.textContent='正在重新连接…'}
 setTimeout(poll,2000)
}
setTimeout(poll,2000)
</script>`)
