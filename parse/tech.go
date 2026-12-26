package parse

import "strings"

// Tech is a language or product that a request can reveal by its path.
type Tech struct {
	Key  string
	Name string
	Base string // the language a product is written in, if that is certain
	Ext  []string
	Has  []string // parts of a path
}

// Techs are in order: products first, because they say more than a language.
var Techs = []Tech{
	{Key: "wordpress", Name: "WordPress", Base: "php", Has: []string{"/wp-admin", "/wp-login.php", "/wp-content/", "/wp-includes/", "/wp-json/", "/wp-config", "/wp-cron.php", "/wlwmanifest.xml", "/xmlrpc.php"}},
	{Key: "drupal", Name: "Drupal", Base: "php", Has: []string{"/sites/default/", "/sites/all/", "/core/misc/drupal", "/misc/drupal.js", "/core/install.php"}},
	{Key: "joomla", Name: "Joomla", Base: "php", Has: []string{"/administrator/index.php", "/administrator/components/", "/administrator/manifests/", "/components/com_", "/media/com_", "/api/index.php/v1/"}},
	{Key: "magento", Name: "Magento", Base: "php", Has: []string{"/skin/frontend/", "/js/mage/", "/app/etc/local.xml", "/app/etc/env.php", "/magento_version"}},
	{Key: "laravel", Name: "Laravel", Base: "php", Has: []string{"/_ignition/", "/telescope/requests", "/storage/logs/laravel", "/livewire/"}},
	{Key: "phpmyadmin", Name: "phpMyAdmin", Base: "php", Has: []string{"/phpmyadmin", "/pma/", "/mysqladmin/", "/myadmin/"}},
	{Key: "sharepoint", Name: "SharePoint", Base: "aspnet", Has: []string{"/_layouts/", "/_vti_bin/", "/_vti_pvt/", "/_api/web/"}},
	{Key: "exchange", Name: "Outlook on the web (Exchange)", Base: "aspnet", Has: []string{"/owa/", "/ecp/", "/autodiscover/", "/ews/exchange", "/mapi/nspi", "/microsoft-server-activesync"}},
	{Key: "umbraco", Name: "Umbraco", Base: "aspnet", Has: []string{"/umbraco/", "/umbraco_client/"}},
	{Key: "dnn", Name: "DNN (DotNetNuke)", Base: "aspnet", Has: []string{"/desktopmodules/", "/dnn.js", "/telerik.web.ui"}},
	{Key: "tomcat", Name: "Tomcat", Base: "java", Has: []string{"/manager/html", "/manager/text", "/host-manager/"}},
	{Key: "weblogic", Name: "WebLogic", Base: "java", Has: []string{"/wls-wsat/", "/_async/asyncresponse", "/console/login/loginform", "/console/css/%252e", "/bea_wls_"}},
	{Key: "jboss", Name: "JBoss", Base: "java", Has: []string{"/jmx-console", "/web-console/", "/invoker/jmxinvoker", "/invoker/readonly"}},
	{Key: "spring", Name: "Spring", Base: "java", Has: []string{"/actuator/", "/jolokia", "/hystrix"}},
	{Key: "confluence", Name: "Confluence or Jira", Base: "java", Has: []string{"/confluence/", "/secure/dashboard.jspa", "/secure/contactadministrators", "/pages/createpage-entervariables.action", "/pages/doenterpagevariables.action"}},
	{Key: "solr", Name: "Solr", Base: "java", Has: []string{"/solr/"}},
	{Key: "jenkins", Name: "Jenkins", Base: "java", Has: []string{"/jenkins/", "/descriptorbyname/", "/securityrealm/user/"}},
	{Key: "elastic", Name: "Elasticsearch", Has: []string{"/_cat/", "/_cluster/health", "/_nodes/", "/_search"}},
	{Key: "containers", Name: "Docker or Kubernetes", Has: []string{"/containers/json", "/containers/create", "/api/v1/pods", "/api/v1/namespaces/", "/v2/_catalog"}},
	{Key: "device", Name: "Router or camera software", Has: []string{"/hnap1", "/boaform/", "/gponform/", "/goform/", "/cgi-bin/luci", "/setup.cgi", "/currentsetting.htm", "/sdk/weblanguage", "/onvif/", "/device.rsp", "/picsdesc.xml", "/webfig/", "/tmunblock.cgi"}},
	{Key: "vpn", Name: "VPN or firewall sign-in", Has: []string{"/dana-na/", "/dana-ws/", "/remote/login", "/remote/fgt_lang", "/remote/logincheck", "/+cscoe+/", "/+cscot+/", "/global-protect/", "/ssl-vpn/", "/vpn/index.html", "/vpns/", "/sslvpn"}},

	{Key: "php", Name: "PHP", Ext: []string{"php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar"}},
	{Key: "aspnet", Name: "ASP.NET or classic ASP", Ext: []string{"aspx", "ashx", "asmx", "ascx", "axd", "asp", "asa", "cshtml", "vbhtml", "svc"}, Has: []string{"/global.asax"}},
	{Key: "java", Name: "Java", Ext: []string{"jsp", "jspx", "jspa", "jspf", "jsf", "faces", "do", "action"}, Has: []string{"/web-inf/", "/axis2/"}},
	{Key: "coldfusion", Name: "ColdFusion", Ext: []string{"cfm", "cfml", "cfc"}, Has: []string{"/cfide/"}},
	{Key: "cgi", Name: "CGI or Perl scripts", Ext: []string{"cgi", "pl", "fcgi"}, Has: []string{"/cgi-bin/"}},
	{Key: "python", Name: "Python", Ext: []string{"py", "pyc", "wsgi"}, Has: []string{"/__debug__/", "/static/admin/css/", "/static/admin/js/"}},
	{Key: "ruby", Name: "Ruby", Ext: []string{"rb", "erb"}, Has: []string{"/rails/info", "/rails/active_storage", "/rails/mailers"}},
	{Key: "node", Name: "Node.js", Has: []string{"/node_modules/", "/_next/", "/_nuxt/"}},
}

var techExt, techIndex = func() (map[string]int, map[string]int) {
	e, k := map[string]int{}, map[string]int{}
	for i, t := range Techs {
		k[t.Key] = i
		for _, x := range t.Ext {
			e[x] = i
		}
	}
	return e, k
}()

// TechName turns a key into a name.
func TechName(key string) string {
	if i, ok := techIndex[key]; ok {
		return Techs[i].Name
	}
	return key
}

// TechsOf lists what a path belongs to: a product, its language, or both. The
// result is empty for paths that say nothing, such as /about or /logo.png.
func TechsOf(path string) (keys []string) {
	if len(path) < 4 || strings.HasPrefix(path, "/.well-known/") {
		return nil
	}
	p := strings.ToLower(path)
	add := func(k string) {
		for _, x := range keys {
			if x == k {
				return
			}
		}
		keys = append(keys, k)
	}
	// Extensions also count in the middle, as in /index.php/news.
	lang := -1
	for i := 0; i < len(p); i++ {
		if p[i] != '.' {
			continue
		}
		j := i + 1
		for j < len(p) && (p[j] >= 'a' && p[j] <= 'z' || p[j] >= '0' && p[j] <= '9') {
			j++
		}
		if j == len(p) || p[j] == '/' || p[j] == ';' {
			if t, ok := techExt[p[i+1:j]]; ok {
				lang = t
				break
			}
		}
		i = j - 1
	}
	for i := range Techs {
		t := &Techs[i]
		if len(t.Has) > 0 && containsAny(p, t.Has) {
			add(t.Key)
			if t.Base != "" {
				add(t.Base)
			}
			break
		}
	}
	if lang >= 0 {
		add(Techs[lang].Key)
	}
	return keys
}
