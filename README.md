
# Miru-Repo

Miru extensions repository | [Miru App Download](https://github.com/miru-project/miru-app) |

This repository publishes **V2 API** extensions only. See
[docs/V2-API.md](docs/V2-API.md) for the full contract.

## Develop your own extension

This repo doubles as the extension development bench. See [plug/README.md](plug/README.md).

- The plug/ folder is a plug-and-play test bench for Go (Scriggo V2) extensions.
- Start from the Go example in [docs/V2-API.md](docs/V2-API.md).
- Edit your plug, then run the dual harness: cd plug && go test -v . (or press F5 in
  VS Code — see .vscode/launch.json). Every entry point runs natively AND through
  the Scriggo VM, printing each result as JSON.
- To publish: the plug file must live at repo/golang/<package>.go (Go) or
  repo/js/<package>.js (JavaScript), with the @package header matching the file
  name and @apiVersion 2. The index.json regenerates automatically on push.
- Only publish extensions for sources you have the right to distribute. Keep
  anything else in the gitignored private/ folder: it is never committed or indexed.

> The bench needs a Go >= 1.27.4 toolchain (the index generator itself is
> stdlib-only). The V2 runtime (miru-core) is vendored as a git submodule, so
> the bench always builds against the pinned upstream API — run
> git submodule update --init --recursive after cloning.

## List
|  Name   | Package | Version | Author | Language | Type | API | Source |
|  ----   | ---- | --- | ---  | --- | --- | --- | --- |
| Jellyfin | jellyfin | v0.1.0 | appdevelpo | all | bangumi | 2 | [Source Code](https://github.com/appdevelpo/repo/blob/master/repo/golang/jellyfin.go) |
| Kavita | kavita | v0.1.0 | appdevelpo | all | manga | 2 | [Source Code](https://github.com/appdevelpo/repo/blob/master/repo/golang/kavita.go) |
| Komga | komga | v0.1.0 | appdevelpo | all | manga | 2 | [Source Code](https://github.com/appdevelpo/repo/blob/master/repo/golang/komga.go) |
