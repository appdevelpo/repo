// ==MiruExtension==
// @name         Komga
// @version      v0.1.0
// @author       appdevelpo
// @lang         all
// @license      MIT
// @package      komga
// @type         manga
// @webSite      https://komga.org
// @icon         https://raw.githubusercontent.com/gotson/komga/master/komga-webui/public/android-chrome-192x192.png
// @description  Read the comics, manga and PDFs on your own Komga server. Enter the server address and login in this extension's settings.
// @apiVersion   2
// @nsfw         false
// ==/MiruExtension==

// Komga — a Go (Scriggo V2) extension for a self-hosted Komga server.
//
// API reference: https://komga.org/docs/openapi/komga-api/. Endpoints used:
//
//   - POST /api/v1/series/list            Latest and Search
//   - GET  /api/v1/series/{id}            Detail
//   - POST /api/v1/books/list             the books of a series
//   - GET  /api/v1/books/{id}/pages       the pages of a book
//   - GET  /api/v1/books/{id}/pages/{n}   one page; PDFs are rendered by the server
//   - GET  /api/v1/libraries, /api/v2/genres   filter options
//
// The login is a username and password although Komga also has API keys: a key
// is only accepted in a header, and the app loads images without headers. A
// username and password can be part of the image address.
//
// EPUB books cannot be read here, unless they consist of images only. They
// need the novel reader, and the app picks its reader from the extension's
// @type. Komga cannot search series by format, so they are still listed.

package plug

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	sdk "github.com/miru-project/miru-core/pkg/extension/golang/sdk"
)

const (
	kgPkg      = "komga"
	kgPageSize = 30
)

type kgSeries struct {
	Id       string `json:"id"`
	Name     string `json:"name"`
	Oneshot  bool   `json:"oneshot"`
	Books    int    `json:"booksCount"`
	Metadata struct {
		Title   string   `json:"title"`
		Summary string   `json:"summary"`
		Genres  []string `json:"genres"`
		Tags    []string `json:"tags"`
	} `json:"metadata"`
	BooksMetadata struct {
		Summary string `json:"summary"`
	} `json:"booksMetadata"`
}

type kgSeriesPage struct {
	Content []kgSeries `json:"content"`
}

type kgBook struct {
	Id       string `json:"id"`
	Name     string `json:"name"`
	Deleted  bool   `json:"deleted"`
	Metadata struct {
		Title  string `json:"title"`
		Number string `json:"number"`
	} `json:"metadata"`
	Media struct {
		Status               string `json:"status"`
		MediaProfile         string `json:"mediaProfile"`
		EpubDivinaCompatible bool   `json:"epubDivinaCompatible"`
	} `json:"media"`
}

type kgBookPage struct {
	Content []kgBook `json:"content"`
}

type kgPage struct {
	Number    int    `json:"number"`
	MediaType string `json:"mediaType"`
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

func kgSetting(key string) string {
	v, err := sdk.GetSetting(kgPkg, key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// kgRegister registers one setting. RegisterSetting overwrites the stored
// value with the one it is given, so the current value is passed back in;
// otherwise the login would be erased on every start.
func kgRegister(key, title, description string) {
	value, err := sdk.GetSetting(kgPkg, key)
	if err != nil {
		value = ""
	}
	sdk.RegisterSetting(sdk.ExtensionSetting{
		Key:         key,
		Title:       title,
		Type:        sdk.SettingInput,
		Value:       value,
		Description: description,
	}, kgPkg)
}

func kgRegisterSettings() {
	kgRegister("server", "Server address", "For example http://192.168.1.10:25600")
	kgRegister("username", "Email", "The email address you sign in to Komga with.")
	kgRegister("password", "Password", "Stored on this device as plain text.")
}

// kgServer returns the server address without a trailing slash.
func kgServer() (string, error) {
	if _, err := sdk.GetSetting(kgPkg, "server"); err != nil {
		// The host runs Load only when the app starts, so right after
		// installation the settings do not exist yet.
		kgRegisterSettings()
	}
	s := kgSetting("server")
	if s == "" || kgSetting("username") == "" {
		return "", fmt.Errorf("Komga is not set up: enter the server address, email and password in this extension's settings")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/"), nil
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

// kgCall performs an API request and decodes the answer into out.
func kgCall(method, path, body string, out any) error {
	server, err := kgServer()
	if err != nil {
		return err
	}
	login := base64.StdEncoding.EncodeToString([]byte(kgSetting("username") + ":" + kgSetting("password")))
	headers := map[string]string{
		"Authorization": "Basic " + login,
		"Accept":        "application/json",
		// The host keeps the session cookie of an earlier login, which would
		// hide that the password in the settings is wrong.
		"Cookie": "KOMGA-SESSION=none",
	}
	if body != "" {
		headers["Content-Type"] = "application/json"
	}
	resp, status, errStr := sdk.Fetch(server+path, method, headers, body, nil)
	switch {
	case status == 0:
		return fmt.Errorf("cannot reach the Komga server: %s", errStr)
	case status == 401:
		return fmt.Errorf("Komga rejected the email or password")
	case status == 405:
		return fmt.Errorf("no Komga server answered at %s: check the address in the settings", server)
	case status >= 300 && status < 400:
		return fmt.Errorf("the Komga server redirects to another address: check http/https and the path in the settings")
	case errStr != "":
		return fmt.Errorf("Komga: %s", errStr)
	}
	if err := json.Unmarshal([]byte(resp), out); err != nil {
		return fmt.Errorf("no Komga server answered at %s: check the address in the settings", server)
	}
	return nil
}

// kgImage builds an image address that carries the login, because the app
// loads images without headers.
func kgImage(server, path string) string {
	login := url.UserPassword(kgSetting("username"), kgSetting("password")).String()
	i := strings.Index(server, "://") + 3
	return server[:i] + login + "@" + server[i:] + path
}

func kgCover(server, seriesID string) string {
	return kgImage(server, "/api/v1/series/"+seriesID+"/thumbnail")
}

// kgPathID reads the id that follows the given path segment of an address.
func kgPathID(address, segment string) (string, error) {
	i := strings.LastIndex(address, "/"+segment+"/")
	if i >= 0 {
		if id := strings.Split(address[i+len(segment)+2:], "/")[0]; id != "" {
			return url.PathEscape(id), nil
		}
	}
	return "", fmt.Errorf("not a Komga %s address: %s", segment, address)
}

// ---------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------

// kgIs is the search condition "field is value".
func kgIs(field, value string) map[string]any {
	return map[string]any{field: map[string]any{"operator": "is", "value": value}}
}

func kgList(kw string, where []any, sort string, page int) ([]sdk.ExtensionListItem, error) {
	if page < 1 {
		page = 1
	}
	where = append(where, map[string]any{"deleted": map[string]any{"operator": "isFalse"}})
	search := map[string]any{"condition": map[string]any{"allOf": where}}
	if kw != "" {
		search["fullTextSearch"] = kw
	}
	body, err := json.Marshal(search)
	if err != nil {
		return nil, err
	}
	path := "/api/v1/series/list?page=" + strconv.Itoa(page-1) + "&size=" + strconv.Itoa(kgPageSize)
	if sort != "" {
		path += "&sort=" + url.QueryEscape(sort)
	}
	var resp kgSeriesPage
	if err := kgCall("POST", path, string(body), &resp); err != nil {
		return nil, err
	}
	server, err := kgServer()
	if err != nil {
		return nil, err
	}
	items := make([]sdk.ExtensionListItem, 0, len(resp.Content))
	for _, s := range resp.Content {
		count := ""
		if !s.Oneshot {
			count = strconv.Itoa(s.Books) + " books"
			if s.Books == 1 {
				count = "1 book"
			}
		}
		items = append(items, sdk.ExtensionListItem{
			Title:  kgTitle(s),
			URL:    server + "/series/" + s.Id,
			Cover:  kgCover(server, s.Id),
			Update: count,
		})
	}
	return items, nil
}

func kgTitle(s kgSeries) string {
	if s.Metadata.Title != "" {
		return s.Metadata.Title
	}
	return s.Name
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

func Load() {
	kgRegisterSettings()
}

func Latest(pkg string, page int) ([]sdk.ExtensionListItem, error) {
	return kgList("", nil, "lastModified,desc", page)
}

func Search(pkg, kw string, page int, filter sdk.Filter) ([]sdk.ExtensionListItem, error) {
	kw = strings.TrimSpace(kw)
	var where []any
	if library := sdk.FirstSelection(filter, "library"); library != "" {
		where = append(where, kgIs("libraryId", library))
	}
	if genres := sdk.SelectionsOf(filter, "genre"); len(genres) > 0 {
		var matches []any
		for _, g := range genres {
			matches = append(matches, kgIs("genre", g))
		}
		where = append(where, map[string]any{"anyOf": matches})
	}
	if status := sdk.FirstSelection(filter, "status"); status != "" {
		where = append(where, kgIs("seriesStatus", status))
	}
	if progress := sdk.FirstSelection(filter, "progress"); progress != "" {
		where = append(where, kgIs("readStatus", progress))
	}

	sort := ""
	switch sdk.FirstSelection(filter, "sort") {
	case "name":
		sort = "metadata.titleSort,asc"
	case "updated":
		sort = "lastModified,desc"
	case "added":
		sort = "created,desc"
	case "released":
		sort = "booksMetadata.releaseDate,desc"
	default:
		// With a keyword the server sorts by relevance.
		if kw == "" {
			sort = "metadata.titleSort,asc"
		}
	}
	return kgList(kw, where, sort, page)
}

func Detail(pkg, address string) (*sdk.ExtensionDetail, error) {
	id, err := kgPathID(address, "series")
	if err != nil {
		return nil, err
	}
	var series kgSeries
	if err := kgCall("GET", "/api/v1/series/"+id, "", &series); err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{"condition": kgIs("seriesId", series.Id)})
	if err != nil {
		return nil, err
	}
	var books kgBookPage
	if err := kgCall("POST", "/api/v1/books/list?unpaged=true&sort="+url.QueryEscape("metadata.numberSort,asc"), string(body), &books); err != nil {
		return nil, fmt.Errorf("load books: %w", err)
	}
	server, err := kgServer()
	if err != nil {
		return nil, err
	}

	var episodes []sdk.ExtensionEpisode
	epubs := 0
	for _, b := range books.Content {
		if b.Deleted || b.Media.Status != "READY" {
			continue
		}
		if b.Media.MediaProfile == "EPUB" && !b.Media.EpubDivinaCompatible {
			epubs++
			continue
		}
		name := b.Metadata.Title
		if name == "" {
			name = b.Name
		}
		if !series.Oneshot && b.Metadata.Number != "" {
			name = "#" + b.Metadata.Number + " - " + name
		}
		episodes = append(episodes, sdk.ExtensionEpisode{Name: name, URL: server + "/book/" + b.Id})
	}

	summary := series.Metadata.Summary
	if summary == "" {
		summary = series.BooksMetadata.Summary
	}
	if epubs > 0 {
		summary = strings.TrimSpace("EPUB books are not supported and are not shown (" + strconv.Itoa(epubs) + ").\n\n" + summary)
	}
	detail := &sdk.ExtensionDetail{
		Title: kgTitle(series),
		URL:   server + "/series/" + series.Id,
		Cover: kgCover(server, series.Id),
		Desc:  summary,
		Tags:  append(series.Metadata.Genres, series.Metadata.Tags...),
	}
	if len(episodes) > 0 {
		detail.Chapters = []sdk.ExtensionEpisodeGroup{{Title: "Books", Episodes: episodes}}
	}
	return detail, nil
}

func Watch(pkg, address string) (*sdk.ExtensionWatch, error) {
	if _, err := kgPathID(address, "book"); err != nil {
		return nil, err
	}
	return &sdk.ExtensionWatch{
		Groups: []sdk.ExtensionMirrorGroup{{
			Title:   "Komga",
			Mirrors: []sdk.ExtensionMirror{{Name: "Komga", URL: address}},
		}},
	}, nil
}

func Mirror(pkg, address string) (*sdk.ExtensionMangaWatchMirror, error) {
	id, err := kgPathID(address, "book")
	if err != nil {
		return nil, err
	}
	var pages []kgPage
	if err := kgCall("GET", "/api/v1/books/"+id+"/pages", "", &pages); err != nil {
		return nil, err
	}
	if len(pages) == 0 {
		return nil, fmt.Errorf("Komga found no pages in this book")
	}
	server, err := kgServer()
	if err != nil {
		return nil, err
	}
	urls := make([]string, 0, len(pages))
	for _, p := range pages {
		path := "/api/v1/books/" + id + "/pages/" + strconv.Itoa(p.Number)
		switch p.MediaType {
		case "image/jpeg", "image/png", "image/webp", "image/gif":
		default:
			// Formats the app may not decode, such as JPEG XL.
			path += "?convert=jpeg"
		}
		urls = append(urls, kgImage(server, path))
	}
	return &sdk.ExtensionMangaWatchMirror{URLs: urls}, nil
}

func CreateFilter(pkg string, filter sdk.Filter) map[string]sdk.FilterDefinition {
	filters := map[string]sdk.FilterDefinition{
		"progress": sdk.NewSelect("Progress", "").
			Option("UNREAD", "Unread").
			Option("IN_PROGRESS", "In progress").
			Option("READ", "Read").Build(),
		"status": sdk.NewSelect("Status", "").
			Option("ONGOING", "Ongoing").
			Option("ENDED", "Ended").
			Option("HIATUS", "Hiatus").
			Option("ABANDONED", "Abandoned").Build(),
		"sort": sdk.NewSelect("Sort by", "").
			Option("name", "Name").
			Option("updated", "Last updated").
			Option("added", "Date added").
			Option("released", "Release date").Build(),
	}

	// Libraries and genres come from the server. Without it the fixed
	// filters above still work.
	var libraries []struct {
		Id   string `json:"id"`
		Name string `json:"name"`
	}
	if kgCall("GET", "/api/v1/libraries", "", &libraries) != nil {
		return filters
	}
	library := sdk.NewSelect("Library", "")
	for _, l := range libraries {
		library = library.Option(l.Id, l.Name)
	}
	filters["library"] = library.Build()

	var genres struct {
		Content []string `json:"content"`
	}
	if kgCall("GET", "/api/v2/genres?unpaged=true", "", &genres) == nil && len(genres.Content) > 0 {
		genre := sdk.NewMultiSelect("Genre", 0, int32(len(genres.Content)))
		for _, g := range genres.Content {
			genre = genre.Option(g, g)
		}
		filters["genre"] = genre.Build()
	}
	return filters
}
