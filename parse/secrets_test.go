package parse

import (
	"strings"
	"testing"
)

func TestSecretsAreHidden(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dozjgNryP4J3jVmNHl0w5N"
	rnd := "aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW3xY"
	for _, c := range []struct{ uri, want string }{
		{"/r?reset_token=abcd1234", "/r?reset_token=[hidden]"},
		{"/r?newPassword=abcd&x=1", "/r?newPassword=[hidden]&x=1"},
		{"/f?X-Amz-Signature=0123abcd&X-Amz-Date=20261229", "/f?X-Amz-Signature=[hidden]&X-Amz-Date=20261229"},
		{"/cb?code=4/0AX4XfWh&state=abc", "/cb?code=[hidden]&state=abc"},
		{"/a?api%5Fkey=abcd1234", "/a?api%5Fkey=[hidden]"},
		{"/a?z=" + rnd, "/a?z=[hidden 32]"},
		{"/a?z=" + jwt, "/a?z=[hidden " + itoa(len(jwt)) + "]"},
		{"/reset/a81bc81b9c4e", "/reset/[hidden]"},
		{"/s/" + rnd + "/x", "/s/[hidden]/x"},
		{"/a?passwort=geheim12&mot_de_passe=secret12", "/a?passwort=[hidden]&mot_de_passe=[hidden]"},
		{"/a?refresh=abcd1234efgh&SAMLart=AAQAAMh48", "/a?refresh=[hidden]&SAMLart=[hidden]"},
		{"/pay?n=4111111111111111&card=4111111111111111", "/pay?n=[hidden]&card=[hidden]"},
		{"/a?q=1;password=hunter22", "/a?q=1;password=[hidden]"},
		{"/a?data=%7B%22password%22%3A%22hunter22%22%7D", "/a?data=%7B%22password%22%3A%22[hidden]%22%7D"},
		{"/bot123456:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw/send", "/[hidden]/send"},
		// ordinary values stay readable
		{"/p?country_code=AU&sort_key=name&page=2", "/p?country_code=AU&sort_key=name&page=2"},
		{"/p?q=the+quick+brown+fox+jumps+over+the+lazy+dog", "/p?q=the+quick+brown+fox+jumps+over+the+lazy+dog"},
		{"/blog/2026-12-29-how-to-monitor-web-traffic-offline", "/blog/2026-12-29-how-to-monitor-web-traffic-offline"},
		{"/order/123e4567-e89b-12d3-a456-426614174000", "/order/123e4567-e89b-12d3-a456-426614174000"},
		{"/static/app.3f2a9c81d0e47b56a1c2d3e4f5a6b7c8.js", "/static/app.3f2a9c81d0e47b56a1c2d3e4f5a6b7c8.js"},
		{"/verify/email", "/verify/email"},
	} {
		r := classify("GET", c.uri, plainUA)
		got := r.Path
		if r.Query != "" {
			got += "?" + r.Query
		}
		if got != c.want {
			t.Errorf("%s: %s, want %s", c.uri, got, c.want)
		}
	}
	if got := maskURL("https://ann:pw@shop.example/reset/a81bc81b9c4e?token=abcd1234#access_token=abcd1234"); got != "https://[hidden]@shop.example/reset/[hidden]?token=[hidden]#access_token=[hidden]" {
		t.Error(got)
	}
	line := `1.2.3.4 - x [bad] "GET /a?password=hunter22&b=1 HTTP/1.1" 200 "https://a.b/?sid=abcd1234" token:abcd1234 ` + jwt
	if got := MaskText(line); strings.Contains(got, "hunter22") || strings.Contains(got, "abcd1234") || strings.Contains(got, jwt) || !strings.HasPrefix(got, `1.2.3.4 - x [bad] "GET /a?password=[hidden]&b=1 HTTP/1.1" 200`) {
		t.Error(got)
	}
	// Hiding a value must not hide what is wrong with it.
	if r := classify("GET", "/a?token=1'+union+select+1,2--", plainUA); r.Threat&SQLi == 0 {
		t.Errorf("%b", r.Threat)
	}
}

func itoa(n int) string { return string(rune('0'+n/10)) + string(rune('0'+n%10)) }
