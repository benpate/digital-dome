# dome

The engine of Digital Dome. A `Dome` checks each HTTP request against its block lists before the application runs, and afterward counts the errors that each client IP address causes, so that a repeat offender is refused before it reaches the application at all. See the [root README](../README.md) for the features and every configuration option.

This package knows nothing about any router. [dome4echo](../dome4echo) adapts it to Echo, and an adapter for another router needs only the two calls below.

```go
d := dome.New(dome.RemoteAddr) // one Dome for the whole process

if err := d.VerifyRequest(request); err != nil {
    // refuse the request: a blocked IP, User-Agent, path, query parameter, or header
}

err = d.HandleError(request, err) // after the handler runs: log it, count it, and return what comes back
```

## Where the lists come from

The built-in lists live in the `constant_*.go` files, and each entry that needs one carries a comment naming the probe it catches.

- **AI crawlers** (`KnownAIBots`) were collected by hand from [Ethan Marcotte](https://ethanmarcotte.com/wrote/blockin-bots/), [nixCraft](https://www.cyberciti.biz/web-developer/block-openai-bard-bing-ai-crawler-bots-using-robots-txt-file/), the `robots.txt` files of [The New York Times](https://www.nytimes.com/robots.txt) and [the BBC](https://www.bbc.co.uk/robots.txt), [IFTAS](https://connect.iftas.org/library/tools-resources/web-crawlers-and-scrapers/), and [Foundation Web Dev](https://www.foundationwebdev.com/2023/11/which-web-crawlers-are-associated-with-ai-crawlers/). The rest come from the [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) project. Each entry names the organization that operates it.
- **Bad bots** (`AllKnownBadBots`) add the list from [nginx-ultimate-bad-bot-blocker](https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker), which is MIT licensed.
- **Paths, query parameters, and request headers** come from scans observed against real servers.
