package parse

import "strings"

// ProductsAsOf is when the list below was last brought up to date.
const ProductsAsOf = "2026-10"

// product is an attack on a named product: all of the texts have to occur.
type product struct {
	name string
	has  []string
}

// known attacks on products, by what the request looks like after
// normalise. The first text should be the rarest.
var known = []product{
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
next:
	for i := range known {
		for _, x := range known[i].has {
			if !strings.Contains(s, x) {
				continue next
			}
		}
		return RCE
	}
	return 0
}
