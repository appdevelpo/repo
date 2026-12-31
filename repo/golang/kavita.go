// ==MiruExtension==
// @name         Kavita
// @version      v0.1.0
// @author       appdevelpo
// @lang         all
// @license      MIT
// @package      kavita
// @type         manga
// @webSite      https://www.kavitareader.com
// @icon         https://raw.githubusercontent.com/Kareadita/Kavita/develop/UI/Web/src/assets/icons/android-chrome-256x256.png
// @description  Read the manga, comics and PDFs on your own Kavita server. Enter the server address and an auth key in this extension's settings.
// @apiVersion   2
// @nsfw         false
// ==/MiruExtension==

// Kavita — a Go (Scriggo V2) extension for a self-hosted Kavita server.
//
// API reference: https://www.kavitareader.com/docs/api/. Endpoints used:
//
//   - POST /api/Series/all-v2             Latest and Search
//   - GET  /api/Series/{id}, /metadata, /series-detail
//   - GET  /api/Reader/chapter-info       page count (also prepares the pages)
//   - GET  /api/Reader/image              one page; PDFs are rendered by the server
//   - GET  /api/Library/libraries, /api/Metadata/genres   filter options
//
// EPUB books are left out. They need the novel reader, and the app picks its
// reader from the extension's @type, so one extension cannot offer both.

package plug

import (
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	sdk "github.com/miru-project/miru-core/pkg/extension/golang/sdk"
)

const (
	kvPkg      = "kavita"
	kvPageSize = 30

	// MangaFormat
	kvEpub = 3
	// kvFormats are the formats that are listed: images, archives and PDF.
	kvFormats = "0,1,4"

	// SeriesFilterField
	kvFieldName     = 1
	kvFieldStatus   = 2
	kvFieldGenres   = 18
	kvFieldLibrary  = 19
	kvFieldProgress = 20
	kvFieldFormats  = 21

	// FilterComparison
	kvEqual       = 0
	kvGreaterThan = 1
	kvLessThan    = 3
	kvContains    = 5
	kvMatches     = 7

	// SeriesSortField
	kvSortName         = 1
	kvSortCreated      = 2
	kvSortChapterAdded = 4
	kvSortReleaseYear  = 6
	kvSortRating       = 8
)

type kvSeries struct {
	Id          int    `json:"id"`
	Name        string `json:"name"`
	LibraryId   int    `json:"libraryId"`
	LibraryName string `json:"libraryName"`
}

type kvNamed struct {
	Id    int    `json:"id"`
	Title string `json:"title"`
	Name  string `json:"name"`
}

type kvMetadata struct {
	Summary string    `json:"summary"`
	Genres  []kvNamed `json:"genres"`
	Tags    []kvNamed `json:"tags"`
}

type kvChapter struct {
	Id     int    `json:"id"`
	Title  string `json:"title"`
	Range  string `json:"range"`
	Pages  int    `json:"pages"`
	Format int    `json:"format"`
}

type kvVolume struct {
	Name     string      `json:"name"`
	Chapters []kvChapter `json:"chapters"`
}

type kvSeriesDetail struct {
	Chapters []kvChapter `json:"chapters"`
	Volumes  []kvVolume  `json:"volumes"`
	Specials []kvChapter `json:"specials"`
}

type kvChapterInfo struct {
	Pages int    `json:"pages"`
	Title string `json:"title"`
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

func kvSetting(key string) string {
	v, err := sdk.GetSetting(kvPkg, key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// kvRegister registers one setting. RegisterSetting overwrites the stored
// value with the one it is given, so the current value is passed back in;
// otherwise the login would be erased on every start.
func kvRegister(key, title, description string) {
	value, err := sdk.GetSetting(kvPkg, key)
	if err != nil {
		value = ""
	}
	sdk.RegisterSetting(sdk.ExtensionSetting{
		Key:         key,
		Title:       title,
		Type:        sdk.SettingInput,
		Value:       value,
		Description: description,
	}, kvPkg)
}

func kvRegisterSettings() {
	kvRegister("server", "Server address", "For example http://192.168.1.10:5000")
	kvRegister("auth_key", "Auth key", "From your Kavita user settings. Stored on this device as plain text.")
}

// kvServer returns the server address without a trailing slash.
func kvServer() (string, error) {
	if _, err := sdk.GetSetting(kvPkg, "server"); err != nil {
		// The host runs Load only when the app starts, so right after
		// installation the settings do not exist yet.
		kvRegisterSettings()
	}
	s := kvSetting("server")
	if s == "" || kvSetting("auth_key") == "" {
		return "", fmt.Errorf("Kavita is not set up: enter the server address and auth key in this extension's settings")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return strings.TrimRight(s, "/"), nil
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

// kvCall performs an API request and decodes the answer into out.
func kvCall(method, path, body string, out any) error {
	server, err := kvServer()
	if err != nil {
		return err
	}
	headers := map[string]string{
		"x-api-key": kvSetting("auth_key"),
		"Accept":    "application/json",
	}
	if body != "" {
		headers["Content-Type"] = "application/json"
	}
	resp, status, errStr := sdk.Fetch(server+path, method, headers, body, nil)
	switch {
	case status == 0:
		return fmt.Errorf("cannot reach the Kavita server: %s", errStr)
	case status == 401:
		return fmt.Errorf("Kavita rejected the auth key: check it in the settings")
	case status == 405:
		return fmt.Errorf("no Kavita server answered at %s: check the address in the settings", server)
	case status >= 300 && status < 400:
		return fmt.Errorf("the Kavita server redirects to another address: check http/https and the path in the settings")
	case errStr != "":
		return fmt.Errorf("Kavita: %s", errStr)
	}
	if err := json.Unmarshal([]byte(resp), out); err != nil {
		return fmt.Errorf("no Kavita server answered at %s: check the address in the settings", server)
	}
	return nil
}

// kvImage builds an image address. Images are loaded by the app without
// headers, so the key travels in the address.
func kvImage(server, path string) string {
	return server + path + "&apiKey=" + url.QueryEscape(kvSetting("auth_key"))
}

func kvCover(server string, seriesID int) string {
	return kvImage(server, "/api/Image/series-cover?seriesId="+strconv.Itoa(seriesID))
}

// ---------------------------------------------------------------------------
// Addresses
// ---------------------------------------------------------------------------

// kvSeriesURL is the page of a series in Kavita's own web client.
func kvSeriesURL(server string, libraryID, seriesID int) string {
	return server + "/library/" + strconv.Itoa(libraryID) + "/series/" + strconv.Itoa(seriesID)
}

// kvPathID reads the number that follows the given path segment.
func kvPathID(address, segment string) (string, error) {
	i := strings.LastIndex(address, "/"+segment+"/")
	if i >= 0 {
		id := strings.Split(address[i+len(segment)+2:], "/")[0]
		if _, err := strconv.Atoi(id); err == nil {
			return id, nil
		}
	}
	return "", fmt.Errorf("not a Kavita %s address: %s", segment, address)
}

// ---------------------------------------------------------------------------
// Lists
// ---------------------------------------------------------------------------

func kvWhere(field, comparison int, value string) map[string]any {
	return map[string]any{"field": field, "comparison": comparison, "value": value}
}

func kvList(where []any, sortField int, ascending bool, page int) ([]sdk.ExtensionListItem, error) {
	if page < 1 {
		page = 1
	}
	where = append(where, kvWhere(kvFieldFormats, kvContains, kvFormats))
	body, err := json.Marshal(map[string]any{
		"statements":  where,
		"combination": 1, // all statements must match
		"limitTo":     0,
		"sortOptions": map[string]any{"sortField": sortField, "isAscending": ascending},
	})
	if err != nil {
		return nil, err
	}
	var series []kvSeries
	path := "/api/Series/all-v2?PageNumber=" + strconv.Itoa(page) + "&PageSize=" + strconv.Itoa(kvPageSize)
	if err := kvCall("POST", path, string(body), &series); err != nil {
		return nil, err
	}
	server, err := kvServer()
	if err != nil {
		return nil, err
	}
	items := make([]sdk.ExtensionListItem, 0, len(series))
	for _, s := range series {
		items = append(items, sdk.ExtensionListItem{
			Title:  s.Name,
			URL:    kvSeriesURL(server, s.LibraryId, s.Id),
			Cover:  kvCover(server, s.Id),
			Update: s.LibraryName,
		})
	}
	return items, nil
}

var kvTag = regexp.MustCompile(`<[^>]*>`)

// kvPlainText turns a summary, which may hold HTML, into text.
func kvPlainText(s string) string {
	s = strings.ReplaceAll(s, "<br>", "\n")
	s = strings.ReplaceAll(s, "<br/>", "\n")
	s = strings.ReplaceAll(s, "<br />", "\n")
	s = strings.ReplaceAll(s, "</p>", "\n")
	return strings.TrimSpace(html.UnescapeString(kvTag.ReplaceAllString(s, "")))
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

func Load() {
	kvRegisterSettings()
}

func Latest(pkg string, page int) ([]sdk.ExtensionListItem, error) {
	return kvList(nil, kvSortChapterAdded, false, page)
}

func Search(pkg, kw string, page int, filter sdk.Filter) ([]sdk.ExtensionListItem, error) {
	var where []any
	if kw = strings.TrimSpace(kw); kw != "" {
		where = append(where, kvWhere(kvFieldName, kvMatches, kw))
	}
	if library := sdk.FirstSelection(filter, "library"); library != "" {
		where = append(where, kvWhere(kvFieldLibrary, kvContains, library))
	}
	if genres := sdk.SelectionsOf(filter, "genre"); len(genres) > 0 {
		where = append(where, kvWhere(kvFieldGenres, kvContains, strings.Join(genres, ",")))
	}
	if status := sdk.FirstSelection(filter, "status"); status != "" {
		where = append(where, kvWhere(kvFieldStatus, kvContains, status))
	}
	switch sdk.FirstSelection(filter, "progress") {
	case "unread":
		where = append(where, kvWhere(kvFieldProgress, kvEqual, "0"))
	case "reading":
		where = append(where, kvWhere(kvFieldProgress, kvGreaterThan, "0"), kvWhere(kvFieldProgress, kvLessThan, "100"))
	case "read":
		where = append(where, kvWhere(kvFieldProgress, kvEqual, "100"))
	}

	switch sdk.FirstSelection(filter, "sort") {
	case "updated":
		return kvList(where, kvSortChapterAdded, false, page)
	case "added":
		return kvList(where, kvSortCreated, false, page)
	case "released":
		return kvList(where, kvSortReleaseYear, false, page)
	case "rating":
		return kvList(where, kvSortRating, false, page)
	}
	return kvList(where, kvSortName, true, page)
}

func Detail(pkg, address string) (*sdk.ExtensionDetail, error) {
	id, err := kvPathID(address, "series")
	if err != nil {
		return nil, err
	}
	var series kvSeries
	if err := kvCall("GET", "/api/Series/"+id, "", &series); err != nil {
		return nil, err
	}
	var meta kvMetadata
	if err := kvCall("GET", "/api/Series/metadata?seriesId="+id, "", &meta); err != nil {
		return nil, fmt.Errorf("load metadata: %w", err)
	}
	var content kvSeriesDetail
	if err := kvCall("GET", "/api/Series/series-detail?seriesId="+id, "", &content); err != nil {
		return nil, fmt.Errorf("load chapters: %w", err)
	}
	server, err := kvServer()
	if err != nil {
		return nil, err
	}

	page := kvSeriesURL(server, series.LibraryId, series.Id)
	seen := map[int]bool{}
	list := func(chapters []kvChapter, name string) []sdk.ExtensionEpisode {
		var episodes []sdk.ExtensionEpisode
		for _, c := range chapters {
			if seen[c.Id] || c.Format == kvEpub {
				continue
			}
			seen[c.Id] = true
			title := name
			if title == "" {
				title = c.Title
			}
			if title == "" {
				title = c.Range
			}
			episodes = append(episodes, sdk.ExtensionEpisode{Name: title, URL: page + "/manga/" + strconv.Itoa(c.Id)})
		}
		return episodes
	}

	chapters := list(content.Chapters, "")
	specials := list(content.Specials, "")
	// What is left in the volumes are files that hold a whole volume.
	var volumes []sdk.ExtensionEpisode
	for _, v := range content.Volumes {
		volumes = append(volumes, list(v.Chapters, v.Name)...)
	}

	var groups []sdk.ExtensionEpisodeGroup
	if len(volumes) > 0 {
		groups = append(groups, sdk.ExtensionEpisodeGroup{Title: "Volumes", Episodes: volumes})
	}
	if len(chapters) > 0 {
		groups = append(groups, sdk.ExtensionEpisodeGroup{Title: "Chapters", Episodes: chapters})
	}
	if len(specials) > 0 {
		groups = append(groups, sdk.ExtensionEpisodeGroup{Title: "Specials", Episodes: specials})
	}

	var tags []string
	for _, g := range meta.Genres {
		tags = append(tags, g.Title)
	}
	for _, t := range meta.Tags {
		tags = append(tags, t.Title)
	}
	return &sdk.ExtensionDetail{
		Title:    series.Name,
		URL:      page,
		Cover:    kvCover(server, series.Id),
		Desc:     kvPlainText(meta.Summary),
		Tags:     tags,
		Chapters: groups,
	}, nil
}

func Watch(pkg, address string) (*sdk.ExtensionWatch, error) {
	if _, err := kvPathID(address, "manga"); err != nil {
		return nil, err
	}
	return &sdk.ExtensionWatch{
		Groups: []sdk.ExtensionMirrorGroup{{
			Title:   "Kavita",
			Mirrors: []sdk.ExtensionMirror{{Name: "Kavita", URL: address}},
		}},
	}, nil
}

func Mirror(pkg, address string) (*sdk.ExtensionMangaWatchMirror, error) {
	id, err := kvPathID(address, "manga")
	if err != nil {
		return nil, err
	}
	// extractPdf has no effect on other formats.
	var info kvChapterInfo
	if err := kvCall("GET", "/api/Reader/chapter-info?extractPdf=true&chapterId="+id, "", &info); err != nil {
		return nil, err
	}
	if info.Pages == 0 {
		return nil, fmt.Errorf("Kavita found no pages in this chapter")
	}
	server, err := kvServer()
	if err != nil {
		return nil, err
	}
	pages := make([]string, 0, info.Pages)
	for i := 0; i < info.Pages; i++ {
		pages = append(pages, kvImage(server, "/api/Reader/image?extractPdf=true&chapterId="+id+"&page="+strconv.Itoa(i)))
	}
	return &sdk.ExtensionMangaWatchMirror{URLs: pages}, nil
}

func CreateFilter(pkg string, filter sdk.Filter) map[string]sdk.FilterDefinition {
	filters := map[string]sdk.FilterDefinition{
		"progress": sdk.NewSelect("Progress", "").
			Option("unread", "Unread").
			Option("reading", "In progress").
			Option("read", "Read").Build(),
		"status": sdk.NewSelect("Status", "").
			Option("0", "Ongoing").
			Option("1", "Hiatus").
			Option("2", "Completed").
			Option("3", "Cancelled").
			Option("4", "Ended").Build(),
		"sort": sdk.NewSelect("Sort by", "name").
			Option("name", "Name").
			Option("updated", "Last chapter added").
			Option("added", "Date added").
			Option("released", "Release year").
			Option("rating", "Rating").Build(),
	}

	// Libraries and genres come from the server. Without it the fixed
	// filters above still work.
	var libraries []kvNamed
	if kvCall("GET", "/api/Library/libraries", "", &libraries) != nil {
		return filters
	}
	library := sdk.NewSelect("Library", "")
	for _, l := range libraries {
		library = library.Option(strconv.Itoa(l.Id), l.Name)
	}
	filters["library"] = library.Build()

	var genres []kvNamed
	if kvCall("GET", "/api/Metadata/genres", "", &genres) == nil && len(genres) > 0 {
		genre := sdk.NewMultiSelect("Genre", 0, int32(len(genres)))
		for _, g := range genres {
			genre = genre.Option(strconv.Itoa(g.Id), g.Title)
		}
		filters["genre"] = genre.Build()
	}
	return filters
}
