package dome

// BlockedPaths lists out common paths that are scanned by bots
// for vulnerabilities.
var BlockedPaths = []string{
	"/application.properties", // Java properties file
	"/.aws/",                  // AWS directory
	"/.aws.yml",               // AWS configuration file
	"/.env",                   // System Environment file
	"/.cgi-bin",               // CGI directory
	".cgi",                    // CGI scripts: login.cgi, swarm.cgi, send_order.cgi (router and camera logins)
	"/.codex/",                // OpenAI Codex CLI credentials: /home/.codex/auth.json
	"/.git/",                  // Git repository
	"/.vscode/",               // Visual Studio Code directory
	"/.msmtprc",               // ???
	"/.svn/",                  // Subversion repository
	"/kube",                   // Kubernetes directory
	",create_function/",       // https://nvd.nist.gov/vuln/detail/CVE-2014-8877
	"/../",                    // Path traversal. Go decodes "%2f" into "/", so an encoded probe arrives here already spelled this way

	".asp",      // ASP files
	".aspx",     // ASPX files
	".php",      // PHP files
	"/php-cgi/", // PHP directories
	"/phpinfo",  // Misc PHP

	"/graphql",     // GraphQL directory
	"/api/graphql", // GraphQL directory
	"/api/gql",     // GraphQL directory

	"/s3cmd",                   // s3cmd configuration file
	"/actuator/",               // Spring Boot Actuator; /actuator/env leaks credentials
	".alfa",                    // ALFA TEaM Shell payloads: bash.alfa, py.alfa, perl.alfa
	"/ALFA_DATA",               // ALFA TEaM Shell data directory
	"cgiapi/",                  // ALFA TEaM Shell CGI directory: alfacgiapi, Erencgiapi
	"/ERENUSE",                 // "Eren" fork of the ALFA TEaM Shell
	"/api/rsc",                 // React Server Components probe
	"/api/trpc",                // tRPC endpoint probe
	"/api/v1/validate/code",    // CVE-2025-3248 (Langflow code-validation RCE)
	"/aspera/faspex",           // CVE-2024-45096 (Aspera Faspex)
	"/cobbler_api",             // Cobbler XML-RPC API
	"/config.json",             // JSON configuration file
	"/debug/default/",          // Yii debug toolbar: /debug/default/view, /debug/default/toolbar
	"/elfinder/connector",      // CVE-2021-32682 (elFinder file manager)
	"/_ignition/",              // Laravel Ignition, CVE-2021-3129 (RCE)
	"/media/system/js/core.js", // Joomla core.js
	"/j_security_check",        // Java EE form login
	"/net/controller.ashx",     // .NET controller
	"/_next",                   // Next.js internals. No trailing slash: probes POST to bare "/_next"
	"/_rsc",                    // React Server Components probe
	"/sftp-config.json",        // CVE-2024-20262 (Cisco IOS Secure Copy)
	"/storage/logs/",           // Laravel log disclosure
	"/utility/ueditor",         // CVE-2023-2245 (Hansun CMS)
	"vita/env",                 // seen in scan logs
	"vite/env",                 // seen in scan logs
	"/__vite",                  // Vite internals, incl. __vite_rsc_findSourceMapURL
	"vite.config.js",           // Vite configuration file
	"/webpack.config.js",       // Webpack configuration file
	"/wp-admin",                // WordPress admin pages
	"/wp-content",              // WordPress content directory
	"/wp-includes",             // WordPress includes directory
	"/wp-json",                 // WordPress JSON directory
	"/zb_users/",               // https://www.cvedetails.com/cve/CVE-2018-9169/
}

// SuspiciousPaths are not preemptively blocked, but count towards a client's score if a request
// whose path CONTAINS one of them returns a 404 error.
var SuspiciousPaths = []string{

	// Site-archive enumeration. These are SOFT-blocked because an application may
	// legitimately serve an archive or a dump; a real download answers 200 and never counts.
	".7z",
	".bak",
	".rar",
	".sql",
	".tar.gz",
	".tgz",
	".zip",

	"/admin.zip",
	"/administrator.zip",
	"/allowurl.txt",
	"/@fs/", // Vite filesystem access. Soft, because an application's own namespace may start with "@"
	"/awsconfig.json",
	".config",
	"/database.sql",
	"/db-admin.php",
	"/.DS_Store",
	"/dump.sql",
	"/.gits",
	"/lkk_ch.js",
	"/sendgrid.env",
	"/twint_ch.js",
	"/win.ini",
	"/ws-config.json",
}

// SuspiciousFullPaths are not preemptively blocked, but count towards a client's score if a request
// whose WHOLE path equals one of them (ignoring a trailing slash) returns a 404 error.
var SuspiciousFullPaths = []string{
	"/about/more",
	"/actopms",
	"/app",
	"/aspera",
	"/aspx",
	"/aws_credentials",
	"/backup",
	"/backups",
	"/bc",
	"/bk",
	"/bkp",
	"/blog",
	"/ckeditor",
	"/config",
	"/credentials",
	"/db",
	"/dbadmin",
	"/db-admin",
	"/env",
	"/FCKeditor",
	"/info",
	"/infos",
	"/include",
	"/includes",
	"/main",
	"/mcp", // MCP endpoint probe
	"/new",
	"/old",
	"/pbhome",
	"/phobome",
	"/phpunit",
	"/Public",
	"/renderers",
	"/rsc", // React Server Components probe
	"/static",
	"/temp",
	"/test",
	"/Ueditor",
	"/ueditor",
	"/wap",
	"/wordpress",
	"/workflow",
	"/wp",
}
