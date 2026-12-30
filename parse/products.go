package parse

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
)

// ProductsAsOf is when the list below was last brought up to date.
const ProductsAsOf = "2026-12"

// product is an attack on a named product: all of the texts have to occur.
type product struct {
	name string
	has  []string
}

// known attacks on products, by what the request looks like after
// normalise. The first text should be the rarest.
var known = []product{
	{"Oracle E-Business Suite", []string{"/oa_html/configurator/uiservlet"}},
	{"Oracle E-Business Suite", []string{"/oa_html/syncservlet"}},
	{"Oracle E-Business Suite", []string{"/oa_html/", "ieshostedsurvey"}},
	{"Ivanti EPMM", []string{"/mifs/c/appstore/fob", "gpath"}},
	{"Ivanti EPMM", []string{"/mifs/c/aftstore/fob", "gpath"}},
	{"Ivanti EPMM", []string{"/mifs/", "/api/v2/featureusage", "format="}},
	{"Ivanti EPMM", []string{"/mifs/aad/api/v2/"}},
	{"Ivanti EPMM", []string{"/mifs/401.jsp"}},
	{"Ivanti EPMM", []string{"/mifs/403.jsp"}},
	{"Windchill", []string{"gw_ready_ok"}},
	{"Windchill", []string{"/windchill/", ".jsp?c="}},
	{"Windchill", []string{"/windchill/", ".jsp?p="}},
	{"Vite", []string{"/@fs/", "../"}},
	{"Vite", []string{"/@fs/etc/"}},
	{"Vite", []string{"/@fs/proc/"}},
	{"Vite", []string{"/@fs/root/"}},
	{"Langflow", []string{"/api/v1/validate/code"}},
	{"Langflow", []string{"/api/v1/build_public_tmp/"}},
	{"Gladinet CentreStack", []string{"/storage/filesvr.dn"}},
	{"SharePoint", []string{"/_layouts/1", "/toolpane.aspx", "displaymode=edit"}},
	{"TeamCity", []string{"jsp=/app/rest"}},
	{"TeamCity", []string{"/app/rest/users/", "/tokens/rpc2"}},
	{"ScreenConnect", []string{"/setupwizard.aspx/"}},
	{"Confluence", []string{"setupcomplete=false"}},
	{"Confluence", []string{"bootstrapstatusprovider"}},
	{"Confluence", []string{"/setup/setupadministrator"}},
	{"Exchange", []string{"autodiscover.json", "@", "powershell"}},
	{"Exchange", []string{"autodiscover.json?@"}},
	{"OFBiz", []string{"/webtools/control/", "requirepasswordchange=y"}},
	{"OFBiz", []string{"/webtools/control/", "programexport"}},
	{"PAN-OS", []string{"/unauth/", "/php/", ".css"}},
	{"PAN-OS", []string{"/php/ztp_gate.php/"}},
	{"Ivanti", []string{"/api/v1/totp/user-backup-code/"}},
	{"Ivanti", []string{"/dana-na/", "/dana/html5acc/"}},
	{"F5 BIG-IP", []string{"/mgmt/tm/util/bash"}},
	{"F5 BIG-IP", []string{"/tmui/", "..;"}},
	{"FortiGate", []string{"/remote/fgt_lang?lang=/"}},
	{"FortiWeb", []string{"/cgi-bin/fwbcgi"}},
	{"Citrix", []string{"/vpns/", "/../"}},
	{"WebLogic", []string{"consolejndi.portal"}},
	{"WebLogic", []string{"/wls-wsat/"}},
	{"WebLogic", []string{"/_async/asyncresponseservice"}},
	{"vCenter", []string{"/vropspluginui/rest/services/uploadova"}},
	{"VMware", []string{"/catalog-portal/ui/oauth/verify", "deviceudid="}},
	{"MOVEit", []string{"/moveitisapi/moveitisapi.dll"}},
	{"SAP NetWeaver", []string{"/developmentserver/metadatauploader"}},
	{"Telerik", []string{"telerik.web.ui.webresource.axd", "type=rau"}},
	{"CrushFTP", []string{"/webinterface/function/", "c2f="}},
	{"Zyxel", []string{"/ztp/cgi-bin/handler"}},
	{"Spring Cloud", []string{"/actuator/gateway/routes"}},
	{"Grafana", []string{"/public/plugins/", "../"}},
	{"D-Link", []string{"/cgi-bin/nas_sharing.cgi"}},
	{"Hikvision", []string{"/sdk/weblanguage"}},
	{"PHPUnit", []string{"eval-stdin.php"}},
	{"PHP-CGI", []string{"php-cgi.exe?"}},
	{"WordPress File Manager", []string{"/wp-file-manager/lib/php/connector"}},
	{"vBulletin", []string{"widget_tabbedcontainer_tab_panel"}},
	{"Zimbra", []string{"/service/extension/backup/mboximport"}},
	// routers and cameras, tried on every address on the internet
	{"LuCI", []string{"/cgi-bin/luci"}},
	{"Boa", []string{"/boaform/"}},
	{"HNAP", []string{"/hnap1"}},
	{"GPON", []string{"/gponform/"}},
	{"Linksys", []string{"/tmunblock.cgi"}},
	{"Netgear", []string{"/setup.cgi?next_file="}},
	{"Tenda", []string{"/goform/set"}},
	{"Camera", []string{"/shell?"}},
}

func products(s string) Threat {
	if len(s) < 6 {
		return 0
	}
	if fits(known, s) {
		return RCE
	}
	if l := more.Load(); l != nil && fits(*l, s) {
		return RCE
	}
	return 0
}

func fits(l []product, s string) bool {
next:
	for i := range l {
		for _, x := range l[i].has {
			if !strings.Contains(s, x) {
				continue next
			}
		}
		return true
	}
	return false
}

// more is what the user added to the list above. It can only add to it.
var more atomic.Pointer[[]product]

const maxProducts = 2000

// UseProducts takes a list of further attacks into use: on each line a name
// and the texts that all have to occur in the address, separated by |. An
// empty reader takes the list out of use.
func UseProducts(r io.Reader) (int, error) {
	var l []product
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "|")
		p := product{name: strings.TrimSpace(f[0])}
		longest := 0
		for _, x := range f[1:] {
			if x = normalise(strings.TrimSpace(x)); x != "" {
				p.has = append(p.has, x)
				longest = max(longest, len(x))
			}
		}
		if longest < 6 { // it would match ordinary requests
			return 0, fmt.Errorf("line %d: give a name, then | and a part of the address with at least 6 characters", n)
		}
		if l = append(l, p); len(l) > maxProducts {
			return 0, fmt.Errorf("more than %d lines", maxProducts)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, err
	}
	more.Store(&l)
	return len(l), nil
}
