package main

import (
	"net/http"
	"slices"
	"time"
)

// Cihazın etkin erişimi (cihaz kartındaki "Etkin erişim" paneli): giden ve gelen izinler, güvenlik duvarıyla aynı
// izin listesinden (grantsAt) üretilir.

type accessRule struct {
	Text    string `json:"text"`   // kuralın okunur özeti (isteğin dilinde)
	Policy  string `json:"policy"` // kuralın geldiği profil
	Reverse bool   `json:"reverse,omitempty"`
	Off     bool   `json:"off,omitempty"` // zaman aralığı şu an dışında
}

type accessPeer struct {
	ID    string       `json:"id"`
	Name  string       `json:"name"`
	Rules []accessRule `json:"rules"`
}

type effAccess struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Profiles   []profRef    `json:"profiles"`
	Missing    int          `json:"missing"`
	ServerMode string       `json:"server_mode"` // host | listed; profilsiz cihazda ""
	Free       bool         `json:"free"`        // profilsiz ve Settings.PeerFree açık: VPN içinde serbest
	Inactive   bool         `json:"inactive"`    // cihaz etkin değil (Peer.active): sunucuda tanımlı değil, listeler boş
	PanelPort  int          `json:"panel_port"`
	Server     []accessRule `json:"server"` // listed kipte sunucu izinleri (sunucu portları ve yayınlanan servisler)
	Out        []accessPeer `json:"out"`    // bu cihazın ulaşabildiği cihazlar
	In         []accessPeer `json:"in"`     // bu cihaza ulaşabilen cihazlar
}

// buildAccess: self cihazının etkin erişimi, lang dilinde. free: Settings.PeerFree. Etkin olmayan (Peer.active) cihaz
// güvenlik duvarındaki gibi ne ulaşır ne ulaşılır.
func buildAccess(lang string, peers []Peer, pols []Policy, self Peer, free bool, panelPort int, now time.Time) effAccess {
	refs, missing, mode := viewAccess(self, pols)
	ea := effectiveAccess(self, pols)
	v := effAccess{ID: self.ID, Name: self.Name, Profiles: refs, Missing: missing, ServerMode: mode, Free: free && !ea.Has,
		PanelPort: panelPort, Server: []accessRule{}, Out: []accessPeer{}, In: []accessPeer{}}
	if !self.active(now) {
		v.Inactive, v.Free = true, false
		return v
	}
	out, in := map[string][]accessRule{}, map[string][]accessRule{}
	add := func(m map[string][]accessRule, id string, r accessRule) {
		if !slices.Contains(m[id], r) {
			m[id] = append(m[id], r)
		}
	}
	for _, g := range grantsAt(peers, pols, now, true) {
		r := accessRule{Text: g.Rule.textIn(lang), Policy: g.Policy, Reverse: g.Reverse, Off: g.Off}
		switch {
		case g.Src == self.ID && g.Dst == "server":
			if !ea.Host { // host kipinde sunucu tarafını host güvenlik duvarı belirler; kuralın etkisi yok
				v.Server = append(v.Server, r)
			}
		case g.Src == self.ID:
			for _, p := range peers {
				if p.ID != self.ID && g.hits(p.ID) {
					add(out, p.ID, r)
				}
			}
		case g.hits(self.ID):
			add(in, g.Src, r)
		}
	}
	if free { // profilsiz cihazlar VPN içinde serbest: profilsiz kaynak her cihaza ulaşır
		fr := accessRule{Text: T(lang, "access.matrix_free", nil)}
		for _, p := range peers {
			if p.ID == self.ID {
				continue
			}
			if v.Free {
				add(out, p.ID, fr)
			}
			if !effectiveAccess(p, pols).Has {
				add(in, p.ID, fr)
			}
		}
	}
	for _, p := range peers {
		if !p.active(now) {
			continue
		}
		if rs, ok := out[p.ID]; ok {
			v.Out = append(v.Out, accessPeer{p.ID, p.Name, rs})
		}
		if rs, ok := in[p.ID]; ok {
			v.In = append(v.In, accessPeer{p.ID, p.Name, rs})
		}
	}
	return v
}

func (a *App) handlePeerAccess(w http.ResponseWriter, r *http.Request) {
	peers, pols := a.snapshot()
	i := slices.IndexFunc(peers, func(p Peer) bool { return p.ID == r.PathValue("id") })
	if i < 0 {
		errCode(w, http.StatusNotFound, "peer.not_found", nil)
		return
	}
	writeJSON(w, http.StatusOK, buildAccess(a.reqLang(r), peers, pols, peers[i], a.getSrv().cfg().PeerFree, a.panelPort(), time.Now()))
}
