package dome

// BlockedPaths lists out common paths that are scanned by bots for vulnerabilities. Each entry
// matches anywhere in a request path, in any letter case.
var BlockedPaths = []string{
	"/application.properties", // Java properties file
	"/.aws/",                  // AWS directory
	"/.aws.yml",               // AWS configuration file
	"/.env",                   // System Environment file
	"/.cgi-bin",               // CGI directory
	"/cgi-bin/",               // CGI directory: /cgi-bin/luci/;stok=/locale (OpenWrt routers)
	".cgi",                    // CGI scripts: login.cgi, swarm.cgi, send_order.cgi (router and camera logins)
	"/.codex/",                // OpenAI Codex CLI credentials: /home/.codex/auth.json
	"/.git",                   // Git repository, plus .gitignore, .gitconfig, .git-credentials
	"/.hg/",                   // Mercurial repository
	"/.vscode/",               // Visual Studio Code directory
	"/.msmtprc",               // msmtp mail client credentials
	"/.svn",                   // Subversion repository
	"/.kube",                  // Kubernetes credentials
	",create_function/",       // https://nvd.nist.gov/vuln/detail/CVE-2014-8877
	"/../",                    // Path traversal. Go decodes "%2f" into "/", so an encoded probe arrives here already spelled this way

	".asp",      // ASP files
	".aspx",     // ASPX files
	".jsp",      // Java Server Pages, incl. web shells: cmd.jsp, jspshell.jsp
	".php",      // PHP files
	"/php-cgi/", // PHP directories
	"/phpinfo",  // Misc PHP

	"/graphql",     // GraphQL directory
	"/api/graphql", // GraphQL directory
	"/api/gql",     // GraphQL directory

	// Credentials, keys, and shell history
	"/.azure/",
	"/.bash_history",
	"/.boto",
	"/.docker/",
	"/.htaccess",
	"/.htdigest",
	"/.htpasswd",
	"/.mysql_history",
	"/.netrc",
	"/.npmrc",
	"/.pgpass",
	"/.s3cfg",
	"/.ssh",
	"/.terraform",
	"/.zsh_history",
	"credentials.json",
	"secrets.json",
	"secrets.yaml",
	"secrets.yml",
	"/wp-config.", // WordPress configuration backups: wp-config.bak, wp-config.txt

	// AI tool credentials
	"/.aider",
	"/.claude",
	"/.cursor/",
	"/.dev.vars", // Cloudflare Wrangler secrets
	"/.gemini/",
	"/.mcp.json",
	"claude_desktop_config.json",
	"openai-api-key.json",

	// Operating system files
	"/boot.ini",
	"/etc/passwd",
	"/proc/self/",
	"/win.ini",

	// Java application servers
	"/meta-inf/",
	"/web-inf/",

	// Network devices, VPNs, and file transfer servers
	"/+cscoe+/",                           // Cisco ASA
	"/autodiscover/autodiscover.xml",      // Microsoft Exchange
	"/boaform/",                           // CVE-2020-8958 (Netlink GPON routers)
	"/dana-na/",                           // Ivanti Connect Secure
	"/developmentserver/metadatauploader", // CVE-2025-31324 (SAP NetWeaver)
	"/global-protect/",                    // CVE-2024-3400 (Palo Alto GlobalProtect)
	"/goanywhere/",                        // CVE-2023-0669, CVE-2024-0204 (Fortra GoAnywhere)
	"/hnap1/",                             // D-Link Home Network Administration Protocol
	"/mgmt/tm/",                           // CVE-2022-1388 (F5 BIG-IP)
	"/mifs/",                              // Ivanti Endpoint Manager Mobile
	"/remote/fgt_lang",                    // CVE-2018-13379 (Fortinet SSL VPN)
	"/tmui/",                              // CVE-2020-5902 (F5 BIG-IP)

	// Database and search consoles
	"/_snapshot/", // Elasticsearch snapshot API
	"/phpmyadmin/",
	"/solr/admin/",

	// File upload and file manager plugins
	"/file-manager/initialize",
	"/jquery-file-upload/", // CVE-2018-9206 (blueimp jQuery File Upload)
	"jquery.filer/",
	"/laravel-filemanager/",
	"/server/php", // jQuery File Upload's PHP handler, under any plugin folder

	// Application frameworks and consoles
	".action",                 // Apache Struts actions: /user.action
	"/api/experimental/dags/", // CVE-2020-11978 (Apache Airflow)
	"/livewire/update",        // CVE-2025-54068 (Laravel Livewire)
	"/system/console",         // Apache Felix and Adobe Experience Manager console

	"/s3cmd",                   // s3cmd configuration file
	"/actuator/",               // Spring Boot Actuator; /actuator/env leaks credentials
	".alfa",                    // ALFA TEaM Shell payloads: bash.alfa, py.alfa, perl.alfa
	"/alfa_data",               // ALFA TEaM Shell data directory
	"cgiapi/",                  // ALFA TEaM Shell CGI directory: alfacgiapi, Erencgiapi
	"/erenuse",                 // "Eren" fork of the ALFA TEaM Shell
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
// whose path CONTAINS one of them, in any letter case, returns a 404 error.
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

	// Build, container, and CI files that a site could conceivably publish
	"/compose.y",
	"/composer.json",
	"/composer.lock",
	"/docker-compose.y",
	"/package.json",
	"/package-lock.json",
	"/.travis.yml",
	"/yarn.lock",

	// Log files
	"/debug.log",
	"/error.log",
	"/npm-debug.log",

	"/readme.html", // WordPress version disclosure

	"/admin.zip",
	"/administrator.zip",
	"/allowurl.txt",
	"/@fs/", // Vite filesystem access. Soft, because an application's own namespace may start with "@"
	"/awsconfig.json",
	".config",
	"/database.sql",
	"/db-admin.php",
	"/.ds_store",
	"/dump.sql",
	"/lkk_ch.js",
	"/sendgrid.env",
	"/twint_ch.js",
	"/ws-config.json",
}

// SuspiciousFullPaths are not preemptively blocked, but count towards a client's score if a request
// whose WHOLE path equals one of them (ignoring a trailing slash and letter case) returns a 404 error.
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
	"/cgi-bin",
	"/ckeditor",
	"/config",
	"/console", // Oracle WebLogic console
	"/credentials",
	"/db",
	"/dbadmin",
	"/db-admin",
	"/dockerfile",
	"/env",
	"/fckeditor",
	"/hnap1",
	"/info",
	"/infos",
	"/include",
	"/includes",
	"/main",
	"/manager/html", // Apache Tomcat manager
	"/mcp",          // MCP endpoint probe
	"/new",
	"/old",
	"/owa", // Outlook Web Access
	"/pbhome",
	"/phobome",
	"/phpmyadmin",
	"/phpunit",
	"/pma", // phpMyAdmin
	"/public",
	"/remote/login", // Fortinet SSL VPN
	"/renderers",
	"/rsc",           // React Server Components probe
	"/server-status", // Apache mod_status
	"/soap",
	"/static",
	"/temp",
	"/test",
	"/ueditor",
	"/wap",
	"/wordpress",
	"/workflow",
	"/wp",
	"/wsman", // CVE-2021-38647 (Microsoft OMI, "OMIGOD")
}
