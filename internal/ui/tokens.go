package ui

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nexus-uw/simple-package-monitor/internal/store"
)

// TokenRow is one row on the /tokens management page.
type TokenRow struct {
	ID       int64
	Name     string
	Scope    string
	Created  string
	LastUsed string
	Active   bool
}

func (u *UI) tokensPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u.renderTokens(w, r, http.StatusOK, "", "", "")
}

func (u *UI) createToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	name := strings.TrimSpace(r.Form.Get("name"))
	scope := strings.TrimSpace(r.Form.Get("scope"))
	if scope == "" {
		scope = store.APITokenScopeRead
	}
	if !store.ValidAPITokenScope(scope) {
		u.renderTokens(w, r, http.StatusBadRequest, "Token scope must be read or enroll.", "", "")
		return
	}
	plain, meta, err := u.st.CreateAPIToken(r.Context(), name, scope)
	if err != nil {
		msg := "Could not create token."
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, store.ErrBadName):
			msg = "Token name must be 1–64 characters using letters, digits, dots, underscores, or hyphens."
			status = http.StatusBadRequest
		case errors.Is(err, store.ErrTokenExists):
			msg = "A token with that name already exists."
			status = http.StatusBadRequest
		}
		u.renderTokens(w, r, status, msg, "", "")
		return
	}
	u.renderTokensScoped(w, r, http.StatusOK, "", plain, meta.Name, meta.Scope)
}

func (u *UI) revokeToken(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimSpace(r.PathValue("id"))
	if id, err := strconv.ParseInt(idStr, 10, 64); err != nil || id <= 0 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := u.st.RevokeAPIToken(r.Context(), idStr); err != nil && !errors.Is(err, store.ErrNotFound) {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/tokens", http.StatusSeeOther)
}

func (u *UI) renderTokens(w http.ResponseWriter, r *http.Request, status int, errMsg, newToken, newTokenName string) {
	u.renderTokensScoped(w, r, status, errMsg, newToken, newTokenName, "")
}

func (u *UI) renderTokensScoped(w http.ResponseWriter, r *http.Request, status int, errMsg, newToken, newTokenName, newTokenScope string) {
	list, err := u.st.ListAPITokens(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	rows := make([]TokenRow, 0, len(list))
	for _, t := range list {
		lastUsed := "never"
		if !t.LastUsedAt.IsZero() {
			lastUsed = t.LastUsedAt.UTC().Format(time.RFC3339)
		}
		rows = append(rows, TokenRow{
			ID:       t.ID,
			Name:     t.Name,
			Scope:    t.Scope,
			Created:  t.CreatedAt.UTC().Format(time.RFC3339),
			LastUsed: lastUsed,
			Active:   t.RevokedAt.IsZero(),
		})
	}
	u.render(w, status, page{
		Title:         "API tokens",
		Error:         errMsg,
		CSRF:          sessionFrom(r.Context()).CSRF,
		Tokens:        rows,
		NewToken:      newToken,
		NewTokenName:  newTokenName,
		NewTokenScope: newTokenScope,
	}, "tokens")
}
