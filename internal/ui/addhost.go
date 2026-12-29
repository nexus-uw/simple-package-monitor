package ui

import (
	"fmt"
	"net/http"
)

// installBlurb is the signed apt repository install from README.md, with the
// server URL and one-time enroll code filled in.
const installBlurb = `sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo/spm-archive.gpg | sudo tee /etc/apt/keyrings/spm-archive.gpg >/dev/null
sudo chmod 0644 /etc/apt/keyrings/spm-archive.gpg
sudo tee /etc/apt/sources.list.d/spm.sources >/dev/null <<'EOF'
Types: deb
URIs: https://raw.githubusercontent.com/nexus-uw/simple-package-monitor/apt-repo
Suites: master
Components: main
Signed-By: /etc/apt/keyrings/spm-archive.gpg
EOF
sudo apt update
sudo apt install spm-agent
sudo spm-agent enroll --server %s --code %s
`

func (u *UI) addHostForm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u.render(w, http.StatusOK, page{
		Title: "Add host",
		CSRF:  sessionFrom(r.Context()).CSRF,
	}, "add-host")
}

func (u *UI) addHost(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	code, err := u.st.CreateUIEnrollCode(r.Context())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	u.render(w, http.StatusOK, page{
		Title: "Add host",
		CSRF:  sessionFrom(r.Context()).CSRF,
		Code:  code,
		Blurb: fmt.Sprintf(installBlurb, u.serverURL(r), code),
	}, "add-host")
}

// serverURL is the https origin agents enroll against: SPM_PUBLIC_URL when
// set, otherwise the request Host. It is always https.
func (u *UI) serverURL(r *http.Request) string {
	host := u.publicHost
	if host == "" {
		host = r.Host
	}
	return "https://" + host
}
