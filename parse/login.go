package parse

import "strings"

// Names sign-in pages commonly have, without their extension.
var loginNames = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`login signin sign-in sign_in log-in log_in logon log-on log_on signon sign-on sign_on
		wp-login xmlrpc auth authenticate authentication authorize session sessions token
		j_security_check j_spring_security_check userlogin user_login user-login adminlogin admin_login admin-login
		dologin do_login do-login loginaction login_action login-action logincheck login_check login-check checklogin check_login check-login
		loginprocess login_process processlogin loginuser login_user login-post loginpost member_login memberlogin accountlogin account_login customerlogin`) {
		loginNames[n] = true
	}
}

// isLogin says whether a normalised path is a sign-in page: by the name of
// the page, whatever its extension, or because it lies below one, such as
// /login/submit.
func isLogin(path string) bool {
	p := strings.Trim(path, "/ ")
	if strings.HasSuffix(p, "administrator/index.php") {
		return true
	}
	parts := strings.Split(p, "/")
	for i, x := range parts {
		if j := strings.IndexAny(x, ".;"); j > 0 { // login.php, login;jsessionid=1
			x = x[:j]
		}
		if i == len(parts)-1 {
			return loginNames[x]
		}
		switch x {
		case "login", "signin", "sign-in", "sign_in", "logon", "wp-login":
			return true
		}
	}
	return false
}

// IsLoginPath says whether a path is a sign-in page.
func IsLoginPath(path string) bool { return isLogin(normalise(path)) }
