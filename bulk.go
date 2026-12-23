package main

import (
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

var groupRe = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,31}$`)

var peerKinds = map[string]bool{"": true, "phone": true, "tablet": true, "laptop": true, "desktop": true, "tv": true, "server": true, "other": true}

func validKind(w http.ResponseWriter, k string) bool {
	if !peerKinds[k] {
		errCode(w, http.StatusBadRequest, "peer.bad_kind", nil)
		return false
	}
	return true
}

func validGroup(w http.ResponseWriter, g string) bool {
	if g != "" && !groupRe.MatchString(g) {
		errCode(w, http.StatusBadRequest, "peer.bad_group", nil)
		return false
	}
	return true
}

type bulkIn struct {
	IDs      []string  `json:"ids"`
	Action   string    `json:"action"` // enable | disable | freeze | unfreeze | delete | policies_add | policies_remove | policies_set | internet | expires | group
	Minutes  int       `json:"minutes"`
	Policies []string  `json:"policies"`
	Internet bool      `json:"internet"`
	Expires  int       `json:"expires_minutes"`
	Group    string    `json:"group"`
	Schedule *Schedule `json:"schedule"` // action=schedule: nil → saatleri kaldır
}

// handleBulk: seçili cihazlara tek işlemle (tek güvenlik duvarı uygulaması) aynı değişikliği yapar.
// Ya hepsi uygulanır ya hiçbiri: bir hata olursa eski durum korunur.
func (a *App) handleBulk(w http.ResponseWriter, r *http.Request) {
	var in bulkIn
	if !decodeN(w, r, &in, 32<<10) {
		return
	}
	if len(in.IDs) == 0 || len(in.IDs) > 500 {
		errCode(w, http.StatusBadRequest, "bulk.none_selected", nil)
		return
	}
	in.Group = strings.TrimSpace(in.Group)
	switch in.Action {
	case "enable", "disable", "unfreeze", "delete", "internet":
	case "freeze":
		if in.Minutes < 1 || in.Minutes > maxFreezeMins {
			errCode(w, http.StatusBadRequest, "peer.bad_freeze_time", nil)
			return
		}
	case "expires":
		if in.Expires < 0 || in.Expires > maxExpireMins {
			errCode(w, http.StatusBadRequest, "peer.expiry_too_long", nil)
			return
		}
	case "group":
		if !validGroup(w, in.Group) {
			return
		}
	case "policies_add", "policies_remove", "policies_set", "schedule":
	default:
		errCode(w, http.StatusBadRequest, "bulk.bad_action", nil)
		return
	}

	sched, serr := normalizeSchedule(in.Schedule)
	if serr != nil {
		errOf(w, http.StatusBadRequest, serr)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var polIDs []string
	switch in.Action {
	case "policies_add", "policies_set":
		var err error
		if polIDs, err = cleanPolicyIDs(a.pol, in.Policies); err != nil {
			errOf(w, http.StatusBadRequest, err)
			return
		}
	case "policies_remove":
		polIDs = in.Policies // bulunamayan (kayıp) bir profilin ataması da kaldırılabilsin
	}
	sel := map[string]bool{}
	for _, id := range in.IDs {
		sel[id] = true
	}
	now := time.Now()
	next := make([]Peer, 0, len(a.peers))
	var names []string // gerçekten değişen cihazlar (yanıt ve günlük)
	found := 0
	var gone []string
	for _, p := range a.peers {
		if !sel[p.ID] {
			next = append(next, p)
			continue
		}
		found++
		if in.Action != "freeze" || p.Enabled { // kapalı cihaz dondurulmaz, sayılmaz
			names = append(names, p.Name)
		}
		switch in.Action {
		case "enable":
			p.Enabled = true
			if p.expired(now) {
				p.ExpiresAt = nil
			}
		case "disable":
			p.Enabled, p.FrozenUntil = false, nil
		case "freeze":
			if p.Enabled {
				t := now.Add(time.Duration(in.Minutes) * time.Minute).UTC()
				p.FrozenUntil = &t
			}
		case "unfreeze":
			p.FrozenUntil = nil
		case "policies_set":
			p.Policies = slices.Clone(polIDs)
		case "policies_add":
			for _, id := range polIDs {
				if !slices.Contains(p.Policies, id) {
					p.Policies = append(p.Policies, id)
				}
			}
			if len(p.Policies) > maxDevicePolicies {
				errCode(w, http.StatusBadRequest, "peer.too_many_policies", map[string]any{"max": maxDevicePolicies})
				return
			}
		case "policies_remove":
			p.Policies = slices.DeleteFunc(slices.Clone(p.Policies), func(id string) bool { return slices.Contains(polIDs, id) })
			if len(p.Policies) == 0 {
				p.Policies = nil
			}
		case "internet":
			p.Internet = in.Internet
		case "expires":
			if in.Expires == 0 {
				p.ExpiresAt = nil
			} else {
				if p.expired(now) {
					p.Enabled = true
				}
				t := now.Add(time.Duration(in.Expires) * time.Minute).UTC()
				p.ExpiresAt = &t
			}
		case "group":
			p.Group = in.Group
		case "schedule":
			p.Schedule = sched
		case "delete":
			gone = append(gone, p.ID)
			continue
		}
		next = append(next, p)
	}
	if found != len(sel) {
		errCode(w, http.StatusNotFound, "bulk.not_found", nil)
		return
	}
	pols, polsChanged := a.pol, false
	if len(gone) > 0 { // silinen cihazları profil kurallarının hedeflerinden çıkar
		pols, polsChanged, _ = dropDevices(a.pol, gone)
	}
	if err := a.applyWith(next, pols); err != nil {
		log.Printf("apply: %v", err)
		a.rollback()
		errCode(w, http.StatusInternalServerError, "apply.failed", map[string]any{"msg": cliErrText(a.reqLang(r), err)})
		return
	}
	a.peers, a.pol = next, pols
	if err := a.savePeers(next); err != nil {
		log.Printf("peers.json yazılamadı: %v", err)
		errCode(w, http.StatusInternalServerError, "apply.not_saved", map[string]any{"msg": err.Error()})
		return
	}
	if polsChanged {
		if err := a.savePolicies(pols); err != nil {
			log.Printf("policies.json yazılamadı: %v", err)
			errCode(w, http.StatusInternalServerError, "apply.not_saved", map[string]any{"msg": err.Error()})
			return
		}
	}
	if len(names) > 0 { // ör. yalnızca kapalı cihazlar dondurulmak istendiyse değişen yok
		kind := "peer_bulk"
		if in.Action == "group" {
			kind = "peer_group" // grup değişikliği erişimi değiştirir (grup varsayılan profilleri)
		}
		a.logReqT(r, kind, "log.peer_bulk."+in.Action, map[string]any{"n": len(names), "names": strings.Join(names, ", ")})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": len(names)})
}
