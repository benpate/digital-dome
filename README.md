# Digital Dome ✨

<img alt="AI-generated image of flying robotic vehicles exploding in a war" src="https://github.com/benpate/digital-dome/raw/main/meta/banner.webp" style="width:100%; display:block; margin-bottom:20px;">


[![Go Reference](https://pkg.go.dev/badge/github.com/benpate/digital-dome.svg)](https://pkg.go.dev/github.com/benpate/digital-dome)
[![Version](https://img.shields.io/github/v/release/benpate/digital-dome?include_prereleases&style=flat-square&color=brightgreen)](https://github.com/benpate/digital-dome/releases)
[![Build Status](https://img.shields.io/github/actions/workflow/status/benpate/digital-dome/go.yml?style=flat-square)](https://github.com/benpate/digital-dome/actions/workflows/go.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/benpate/digital-dome?style=flat-square)](https://goreportcard.com/report/github.com/benpate/digital-dome)
[![Codecov](https://img.shields.io/codecov/c/github/benpate/digital-dome.svg?style=flat-square)](https://codecov.io/gh/benpate/digital-dome)

## Opinionated Shield from AIs and Malicious Scanners

Digital Dome is a fast, minimal web application firewall that uses request information to protect a site against AI scanners. It hosts several configurable rules, along with sensible (if aggressive) defaults.

## Quickstart

```golang
import github.com/benpate/digital-dome/dome
import github.com/benpate/digital-dome/dome4echo

domeConfig := dome.New(dome.RemoteAddr) // Create a new digital dome (using sensible defaults)
middleware := dome4echo.New(domeConfig)  // Create echo middleware
e.Pre(middleware)                        // Use the middleware

// easy peasy.
```

The first argument to `dome.New()` is a required `ClientIPResolver` — a `func(*http.Request) string` that returns the "real" client IP for a request. This is the address Digital Dome uses when tracking and blocking bad actors, so it must reflect the true client. Pass the built-in `dome.RemoteAddr` when Dome runs *without* a trusted proxy in front of it: it reads the TCP peer address, which cannot be spoofed by request headers. If you run behind a proxy (Cloudflare, a load balancer, etc.), supply your own resolver backed by a trusted-proxy strategy so a malicious client can't forge its IP via headers.

## Block AI Scrapers

Digital Dome keeps a list of AI crawlers, agents, and scrapers, and refuses any request whose `User-Agent` contains one of them before it reaches your application. Matching ignores letter case, so `GPTBot`, `gptbot`, and `GPTBOT` are the same rule.

The list began as a hand-collected set and now also covers the agents tracked by the [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) project. Each entry in [`KnownAIBots`](https://github.com/benpate/digital-dome/blob/main/dome/constant_userAgents.go) names the organization that operates it. Facebook's link preview fetcher (`facebookexternalhit`) and Google's search crawlers are left out on purpose, so shared links and search results keep working.

In addition, since every legitimate browser includes a `User-Agent` value, requests with an empty value are also automatically blocked.

```
AddSearchBot
AdsBot-Google
AgentDataBot
AgentTimes
AGI Agent
AI2Bot
AIWebIndex
amazon-kendra
amazon-QBusiness
Amazonbot
AmazonBuyForMe
Amzn-SearchBot
Amzn-User
Andibot
Anomura
anthropic-ai
ApifyBot
ApifyWebsiteContentCrawler
Applebot
Applebot-Extended
Aranet-SearchBot
atlassian-bot
Awario
AwarioRssBot
AwarioSmartBot
AzureAI-SearchBot
bedrockbot
bigsur.ai
BixelBot
Bravebot
Brightbot
BuddyBot
Bytespider
CartAI Agentic Commerce
CCBot
Channel3Bot
ChatGLM-Spider
ChatGPT
ChatGPT-User
Claude
Claude-Web
ClaudeBot
CledaraBot
Cloudflare-AutoRAG
CloudflareBrowserRenderingCrawler
CloudVertexBot
Codex
cohere-ai
cohere-training-data-crawler
Cotoyogi
CragCrawler
Crawl4AI
Crawlspace
Cursor
DataForSeoBot
Datenbank Crawler
DeepSeekBot
Devin
Diffbot
DuckAssistBot
EchoboxBot
ElevenlabsBot
ElevenlabsCrawler
ERNIEBot
ExaSearchBot
ExaUser
Factset_spyderbot
FirecrawlAgent
FriendlyCrawler
GeistHaus-PageFetcher
Gemini-Deep-Research
GeneralRetrievalBot
Google-Agent
Google-CloudVertexBot
Google-Extended
Google-Firebase
Google-Gemini-CLI
Google-GeminiNotebook
GoogleAgent-Mariner
GoogleAgent-URLContext
GoogleOther
GPTBot
Grok Bot
GrokAppAndroid
GrokBot
Haiku-SearchBot
HarkBot
HatchFeed
HenkBot
Hunyuan
iAskBot
iaskspider
ICC-Crawler
ImagesiftBot
imageSpider
img2dataset
ISSCyberRiskCrawler
kagi-fetcher
Kangaroo Bot
KeenableBot
Kimi-Agent
Kimi-SearchBot
Kimi-User
KimiBot
KlaviyoAIBot
KunatoCrawler
laion-huggingface-processor
LAIONDownloader
Lightpanda
Liner-User
LinerBot
Linguee Bot
LinkupBot
magpie-crawler
Manus-User
Meta-ExternalAgent
meta-externalagent
meta-externalfetcher
meta-webindexer
MiniMaxAgent
MistralAI-Index
MistralAI-Training
MistralAI-User
MoonshotBot
Mozilla-Tabstack
MyCentralAIScraperBot
NagetBot
netEstate Imprint Crawler
news-please
newsai
NewsNow
NotebookLM
NovaAct
OAI-AdsBot
OAI-SearchBot
omgili
omgilibot
OpenAI
opencode
PanguBot
Payhawk Invoice Fetching Agent
peer39_crawler
Perplexity-User
PerplexityBot
PetalBot
PhindBot
Poggio-Citations
Poseidon Research Crawler
qodercli
QualifiedBot
Querit-SearchBot
QueritBot
QuillBot
Quora-Bot
QwenBot
Reflectionbot
SBIntuitionsBot
Scrapy
ScryBot
Shap-User
ShapBot
Sidetrade indexer bot
TavilyBot
Terra Cotta
TerraCotta
Thinkbot
TikTokSpider
Timpibot
TongyiBot
TurnitinBot
TwinAgent
Twitterbot
UseAI
WARDBot
Webzio-Extended
wpbot
WRTNBot
xAI-Grok
YaK
Yandex
YiBot
YiyanBot
YouBot
ZanistaBot
```

## Block Commonly Scanned Paths

Like the list of User-Agent strings above, Digital Dome also maintains a list of URL paths that are commonly scanned for vulnerabilities. For instance, default WordPress directories are commonly scanned as a precursor to hacking a server. Since Digital Dome is built specifically for Go applications, there's no problem blocking every directory related to WordPress.

## Block Probes That Hide In The Query String

Some frameworks expose the same endpoint two ways. WordPress serves its entire REST API from `?rest_route=` when a site uses plain permalinks, so a scanner blocked at `/wp-json` simply asks for `/?rest_route=/batch/v1` instead, and the path blocklist never sees it.

Digital Dome blocks a request that carries any query parameter in the `BlockedQueryParams` list. Matching is by parameter **name**, and exactly, unlike every other list here. A query *value* is attacker-controlled, and a substring rule over values would fire on ordinary traffic — a link preview or an oEmbed lookup whose target URL merely mentions the pattern.

```golang
domeConfig := dome.New(                       // Create the digital dome shield
    dome.RemoteAddr,                          // Resolve the "real" client IP for each request
    dome.BlockQueryParams("rest_route", "XDEBUG_SESSION_START"), // Replace the default list
)
```

## Block Requests Carrying Another Framework's Headers

Some probes are aimed at pages your application really serves, so no path rule can reach them. A Next.js Server Actions scanner `POST`s to `/`, `/about`, and `/blog` with a `Next-Action` header, and the only thing wrong with the request is that header.

Digital Dome blocks a request that carries any header in the `BlockedRequestHeaders` list. As with query parameters, matching is by header **name**, exactly (after canonicalization), and never by value. The default list holds only headers that no client sends to a Go application: Next.js internals and a scanner kit's misspelled `X-Forwared`.

```golang
domeConfig := dome.New(                         // Create the digital dome shield
    dome.RemoteAddr,                            // Resolve the "real" client IP for each request
    dome.BlockRequestHeaders(append(dome.BlockedRequestHeaders, "X-Original-Url")...), // Extend the default list
)
```

Leave out any header your own proxy might add. `True-Client-Ip`, `X-Client-Ip`, and `X-Azure-ClientIP` are all spoofed by scanners, and all set by some CDN or load balancer in front of a legitimate deployment.

## Block Malicious IP Addresses

Digital Dome tracks errors generated by your application and returned through the middleware. 

If a specific IP address generates too many errors in a designated timespan, future requests from that IP will be blocked before they reach your application. 

The length of time an IP is blocked grows with the number of bad requests they make — staying short for the first several errors, then increasing up to a maximum of two hours per request. So, honest mistakes will heal quickly and automatically, and script-kiddie scanners will ban themselves into oblivion.

By default, Digital Dome counts all `StatusForbidden` responses towards the quota for any IP address, and begins blocking all traffic after 5 forbidden requests within one minute. You can calibrate the kinds of responses that trigger this behavior using the `BlockStatusCodes()` option.

```golang
domeConfig := dome.New(             // Create the digital dome shield
    dome.RemoteAddr,             // Resolve the "real" client IP for each request
    dome.BlockStatusCodes(404),     // Choose status codes to trigger blocking behavior
)
```

## Configuration Options

Digital Dome uses optional functional parameters to configure its behavior. You can apply these at startup when you create the dome, or afterward when your app is running.

```golang
dd := dome.New(                         // Apply options at creation time
    dome.RemoteAddr,                 // Resolve the "real" client IP for each request (REQUIRED)
    dome.BlockKnownAIBots(),            // Block AI bots only (instead of the default bad-bot list)
    dome.BlockPaths(dome.BlockedPaths...), // Block the built-in list of commonly scanned paths
    dome.BlockCache(2048),              // Expand the size of the blocked IP cache
)

dd.With(dome.BlockStatusCodes(404)) // Or apply other options later
```

| Option | Description |
|--------|-------------|
| **Block User Agents** | |
| `BlockUserAgents(strings...)` | Digital Dome can block requests based on any number of provided `User-Agent` strings. It uses an efficient [Aho-Corasick](https://github.com/cloudflare/ahocorasick) string matching algorithm from CloudFlare to perform this operation quickly. Each value matches anywhere inside the `User-Agent`, in any letter case. |
| `BlockKnownAIBots()` | Digital Dome maintains a [list of known AI bots](https://github.com/benpate/digital-dome/blob/main/dome/constant_userAgents.go#L11) that it can compare against each request's `User-Agent` |
| `BlockKnownBadBots()` | (DEFAULT) Digital Dome maintains a [list of known bad actors](https://github.com/benpate/digital-dome/blob/main/dome/constant_userAgents.go#L69) that it can compare against each request's `User-Agent`. This includes all of the AI bots listed above, plus several hundred more non-search-engine user agents that are used for scraping your website. |
| **Block Paths** | |
| `BlockPaths(strings...)` | Digital Dome can block requests based on any number of provided path names. As with `User-Agent` blocking, it uses an efficient Aho-Corasick string matching algorithm from CloudFlare to perform this operation quickly, and each value matches anywhere inside the path, in any letter case. By default, `New()` blocks the built-in [`BlockedPaths`](https://github.com/benpate/digital-dome/blob/main/dome/constant_paths.go) list of commonly scanned paths. |
| `SoftBlockPaths(strings...)` | Soft-blocked paths are not blocked outright. Instead, requests are allowed through, but if they return a `404 Not Found` error, they count toward the requesting IP's block quota. Each value matches anywhere inside the path, in any letter case, so use it only for values that cannot sit inside an ordinary page name, such as file extensions and file names. By default, `New()` soft-blocks the built-in [`SuspiciousPaths`](https://github.com/benpate/digital-dome/blob/main/dome/constant_paths.go) list. |
| `SoftBlockFullPaths(strings...)` | Works like `SoftBlockPaths`, but each value matches only the whole path, with or without a trailing slash, in any letter case. Repeated slashes count as one, so `/blog` also matches `//blog`. `/blog` scores a 404 on `/blog` and `/blog/`, not on `/blog-archive` or `/blog/old-post`. Use it for plain words that a site might also use as a page name. By default, `New()` soft-blocks the built-in [`SuspiciousFullPaths`](https://github.com/benpate/digital-dome/blob/main/dome/constant_paths.go) list. |
| **Block Query Parameters** | |
| `BlockQueryParams(strings...)` | Digital Dome blocks any request carrying one of these query parameter **names**, whatever path it is aimed at. Unlike the lists above, this one matches names exactly rather than by substring, because a query value is attacker-controlled. By default, `New()` blocks the built-in [`BlockedQueryParams`](https://github.com/benpate/digital-dome/blob/main/dome/constant_queryParams.go) list. |
| **Block Request Headers** | |
| `BlockRequestHeaders(strings...)` | Digital Dome blocks any request carrying one of these request header **names**, whatever its value. Names are matched exactly, after canonicalization, so `next-action` and `Next-Action` are the same rule. By default, `New()` blocks the built-in [`BlockedRequestHeaders`](https://github.com/benpate/digital-dome/blob/main/dome/constant_requestHeaders.go) list. |
| **Log Errors** | |
| `LogDatabase(data.Collection)` | Digital Dome can log failed requests to a database if a data.Collection is provided to this Option (see Storage below) |
| `LogStatusCodes(ints...)` | Customize which status codes are logged using this Option. The default is `StatusNotFound` (404). |
| **Block Malicious Requests** | |
| `BlockStatusCodes(ints...)` | Digital Dome can track when requests trigger specific errors (for example, `StatusForbidden`) and block all requests from that IP address. See "Block Malicious IP Addresses" above for details. The default is `StatusForbidden` (403). |
| `BlockCache(capacity)` | This option sets the capacity of the blocked IP address cache. Default is 1024 IP addresses. |

## Custom Router Middleware

Digital Dome is built to work with any Go HTTP Router library or framework. There is currently one adapter, made for [labstack echo](https://echo.labstack.com). Middleware adapters are very easy to make, so if your router is not listed below, please [file an issue](https://github.com/benpate/digital-dome/issues) to get one made.

## Custom Database Storage

Digital Dome uses a [storage adapter](https://github.com/benpate/data) to write log files to a database. Currently, I have only written an adapter for MongoDB, but adapters can be written for any database, so please [file an issue](https://github.com/benpate/digital-dome/issues) to make one for your chosen database.

To begin writing log files, simply pass a `data.Collection` into the `LogDatabase` option, and Digital Dome will use it whenever it needs to log a request. Each record names the request's host and path, with every query value replaced by `REDACTED`, because a query value can be a password reset token or a webhook secret.

```golang
db, err := mongodb.Connect(...)          // Connect to mongodb
collection := mongodb.                   // Wrap mongo with a data.Collection adapter
    NewSession(db).
    Collection("DigitalDome_LogFiles") 

domeConfig := dome.New(                  // Create the digital dome shield
    dome.RemoteAddr,                  // Resolve the "real" client IP for each request
    dome.LogDatabase(collection),        // Use this database collection to log errors
    dome.LogStatusCodes(404),            // Choose status codes to log
)  
```

## Banner Image Used Without Permission

**Image Credits. None.** The banner image was an AI-generated using https://www.freepik.com. AI images cannot be copyrighted or owned by anyone. Savor the delicious irony.

## No Warranty

Digital Dome is a solid defense against many AI scanners and malicious bots. But it is not a complete Web Application Firewall, and it comes with NO WARRANTIES or GUARANTEES against any particular online threats. Be mindful.

## Pull Requests Welcome

The battle against rampant AIs is ongoing, and this module will require constant upkeep to stay current. I will happily accept any and all experience reports, use cases, and contributions that will make Digital Dome better. If you have an idea for making Digital Dome better, [file an issue](https://github.com/benpate/digital-dome/issues) or [send in a pull request](https://github.com/benpate/digital-dome/pulls). We're all in this together! ✨
