// ==MiruExtension==
// @name         Jellyfin
// @version      v0.1.0
// @author       appdevelpo
// @lang         all
// @license      MIT
// @package      jellyfin
// @type         bangumi
// @webSite      https://jellyfin.org
// @icon         https://avatars.githubusercontent.com/u/45698031
// @description  Browse and play the movies and shows on your own Jellyfin server. Enter the server address and login in this extension's settings.
// @apiVersion   2
// @nsfw         false
// ==/MiruExtension==

// Jellyfin — a Go (Scriggo V2) extension for a self-hosted Jellyfin server.
//
// API reference: https://api.jellyfin.org. Endpoints used:
//
//   - POST /Users/AuthenticateByName      login, returns a token and user id
//   - GET  /Items                         Latest and Search
//   - GET  /Items/{id}                    Detail
//   - GET  /Shows/{id}/Episodes           the episodes of a series
//   - GET  /UserViews, /Genres            filter options
//   - POST /Items/{id}/PlaybackInfo       media sources and transcode URLs
//   - GET  /Videos/{id}/stream            the original file
//   - GET  /Videos/{id}/{source}/Subtitles/{index}/Stream.{format}
//
// It only reads. Server administration (such as UpdateConfiguration) needs an
// administrator login and has no place in a player.

package plug

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	sdk "github.com/miru-project/miru-core/pkg/extension/golang/sdk"
)

const (
	jfPkg      = "jellyfin"
	jfVersion  = "0.1.0"
	jfPageSize = 30
	// jfTypes are the library entries that are listed. Episodes are reached
	// through their series.
	jfTypes = "Movie,Series,Video,MusicVideo"
)

// The login, kept across calls. jfLogin is the server and account it belongs
// to, so that editing the settings logs in again.
var (
	jfLogin  string
	jfToken  string
	jfUserID string
)

type jfAuthResponse struct {
	AccessToken string
	User        struct {
		Id string
	}
}

type jfItem struct {
	Id                string
	Name              string
	Type              string
	Overview          string
	ProductionYear    int
	Genres            []string
	ImageTags         map[string]string
	SeasonName        string
	SeasonId          string
	IndexNumber       *int
	IndexNumberEnd    *int
	ParentIndexNumber *int
}

type jfItemsResponse struct {
	Items []jfItem
}

type jfStream struct {
	Type                 string
	Codec                string
	Language             string
	DisplayTitle         string
	Index                int
	Width                int
	Height               int
	IsTextSubtitleStream bool
}

type jfSource struct {
	Id             string
	Name           string
	Container      string
	Bitrate        int
	VideoType      string
	TranscodingUrl string
	MediaStreams   []jfStream
}

type jfPlaybackInfo struct {
	MediaSources []jfSource
	ErrorCode    string
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

func jfSetting(key string) string {
	v, err := sdk.GetSetting(jfPkg, key)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// jfRegister registers one setting. RegisterSetting overwrites the stored
// value with the one it is given, so the current value is passed back in;
// otherwise the login would be erased on every start.
func jfRegister(key, title, description, initial string) {
	value, err := sdk.GetSetting(jfPkg, key)
	if err != nil || value == "" {
		value = initial
	}
	sdk.RegisterSetting(sdk.ExtensionSetting{
		Key:         key,
		Title:       title,
		Type:        sdk.SettingInput,
		Value:       value,
		Description: description,
	}, jfPkg)
}

func jfRegisterSettings() {
	id := make([]byte, 16)
	rand.Read(id)
	jfRegister("server", "Server address", "For example http://192.168.1.10:8096", "")
	jfRegister("username", "Username", "", "")
	jfRegister("password", "Password", "Stored on this device as plain text. Leave empty if the account has none.", "")
	// Jellyfin allows one login per user and device, so two installations
	// sharing an id would keep signing each other out.
	jfRegister("device_id", "Device ID", "Generated automatically. Identifies this app to the server.", hex.EncodeToString(id))
}

// jfServer returns the server address without a trailing slash.
func jfServer() (string, error) {
	if _, err := sdk.GetSetting(jfPkg, "server"); err != nil {
		// The host runs Load only when the app starts, so right after
		// installation the settings do not exist yet.
		jfRegisterSettings()
	}
	s := jfSetting("server")
	if s == "" || jfSetting("username") == "" {
		return "", fmt.Errorf("Jellyfin is not set up: enter the server address and username in this extension's settings")
	}
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	// Accept an address copied from the browser (http://host/web/#/home).
	if i := strings.Index(s, "/web/"); i > 0 {
		s = s[:i]
	}
	return strings.TrimSuffix(strings.TrimRight(s, "/"), "/web"), nil
}

// ---------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------

func jfAuthorization(token string) string {
	h := `MediaBrowser Client="Miru", Device="Miru", DeviceId="` + jfSetting("device_id") + `", Version="` + jfVersion + `"`
	if token != "" {
		h += `, Token="` + token + `"`
	}
	return h
}

func jfSend(method, target, token, body string) (string, int, error) {
	headers := map[string]string{
		"Authorization": jfAuthorization(token),
		"Accept":        "application/json",
	}
	if body != "" {
		headers["Content-Type"] = "application/json"
	}
	resp, status, errStr := sdk.Fetch(target, method, headers, body, nil)
	if status == 0 {
		return "", 0, fmt.Errorf("cannot reach the Jellyfin server: %s", errStr)
	}
	if status >= 300 && status < 400 {
		return "", status, fmt.Errorf("the Jellyfin server redirects to another address: check http/https and the path in the settings")
	}
	if errStr != "" {
		return resp, status, fmt.Errorf("Jellyfin: %s", errStr)
	}
	return resp, status, nil
}

// jfSignIn logs in unless a login for the current settings is cached.
func jfSignIn(server string) error {
	user := jfSetting("username")
	password := jfSetting("password")
	login := server + "\n" + user + "\n" + password
	if jfToken != "" && jfLogin == login {
		return nil
	}
	body, err := json.Marshal(map[string]string{"Username": user, "Pw": password})
	if err != nil {
		return err
	}
	resp, status, err := jfSend("POST", server+"/Users/AuthenticateByName", "", string(body))
	if status == 401 {
		return fmt.Errorf("Jellyfin rejected the username or password")
	}
	if status == 404 || status == 405 {
		return fmt.Errorf("no Jellyfin server answered at %s: check the address in the settings", server)
	}
	if err != nil {
		return err
	}
	var auth jfAuthResponse
	if json.Unmarshal([]byte(resp), &auth) != nil || auth.AccessToken == "" {
		return fmt.Errorf("no Jellyfin server answered at %s: check the address in the settings", server)
	}
	jfToken = auth.AccessToken
	jfUserID = auth.User.Id
	jfLogin = login
	return nil
}

// jfCall performs an API request and decodes the answer into out. The path may
// contain {user}, which becomes the id of the signed-in user.
func jfCall(method, path, body string, out any) error {
	server, err := jfServer()
	if err != nil {
		return err
	}
	for attempt := 0; ; attempt++ {
		if err := jfSignIn(server); err != nil {
			return err
		}
		target := server + strings.ReplaceAll(path, "{user}", jfUserID)
		resp, status, err := jfSend(method, target, jfToken, body)
		if status == 401 && attempt == 0 {
			// The token was revoked: sign in once more.
			jfToken = ""
			continue
		}
		if err != nil {
			return err
		}
		if err := json.Unmarshal([]byte(resp), out); err != nil {
			return fmt.Errorf("unexpected answer from Jellyfin: %w", err)
		}
		return nil
	}
}

// ---------------------------------------------------------------------------
// Items
// ---------------------------------------------------------------------------

// jfItemURL is the page of an item in Jellyfin's own web client.
func jfItemURL(server, id string) string {
	return server + "/web/#/details?id=" + id
}

// jfParam reads a parameter from an item or mirror URL. The address carries
// its parameters behind a "#", where net/url does not look.
func jfParam(address, name string) string {
	i := strings.LastIndex(address, "?")
	if i < 0 {
		return ""
	}
	q, err := url.ParseQuery(address[i+1:])
	if err != nil {
		return ""
	}
	return q.Get(name)
}

func jfItemID(address string) (string, error) {
	id := jfParam(address, "id")
	if id == "" {
		return "", fmt.Errorf("not a Jellyfin item: %s", address)
	}
	return url.PathEscape(id), nil
}

func jfCover(server string, it jfItem) string {
	tag := it.ImageTags["Primary"]
	if tag == "" {
		return ""
	}
	return server + "/Items/" + it.Id + "/Images/Primary?maxWidth=400&quality=90&tag=" + url.QueryEscape(tag)
}

func jfList(q url.Values, page int) ([]sdk.ExtensionListItem, error) {
	if page < 1 {
		page = 1
	}
	q.Set("recursive", "true")
	q.Set("collapseBoxSetItems", "false")
	q.Set("startIndex", strconv.Itoa((page-1)*jfPageSize))
	q.Set("limit", strconv.Itoa(jfPageSize))
	var resp jfItemsResponse
	if err := jfCall("GET", "/Items?userId={user}&"+q.Encode(), "", &resp); err != nil {
		return nil, err
	}
	server, err := jfServer()
	if err != nil {
		return nil, err
	}
	items := make([]sdk.ExtensionListItem, 0, len(resp.Items))
	for _, it := range resp.Items {
		year := ""
		if it.ProductionYear > 0 {
			year = strconv.Itoa(it.ProductionYear)
		}
		items = append(items, sdk.ExtensionListItem{
			Title:  it.Name,
			URL:    jfItemURL(server, it.Id),
			Cover:  jfCover(server, it),
			Update: year,
		})
	}
	return items, nil
}

func jfEpisodeName(it jfItem) string {
	if it.IndexNumber == nil {
		return it.Name
	}
	number := strconv.Itoa(*it.IndexNumber)
	if it.IndexNumberEnd != nil {
		number += "-" + strconv.Itoa(*it.IndexNumberEnd)
	}
	return number + ". " + it.Name
}

// ---------------------------------------------------------------------------
// Playback
// ---------------------------------------------------------------------------

// jfQuality is a transcoding target.
type jfQuality struct {
	name    string
	width   int
	bitrate int
	// minWidth is the source width from which the target is offered. It is
	// below the target's own width because films are often cropped.
	minWidth int
}

func jfQualities() []jfQuality {
	return []jfQuality{
		{name: "1080p", width: 1920, bitrate: 8000000, minWidth: 1500},
		{name: "720p", width: 1280, bitrate: 4000000, minWidth: 1000},
		{name: "480p", width: 854, bitrate: 1500000, minWidth: 0},
	}
}

func jfVideo(src jfSource) jfStream {
	for _, s := range src.MediaStreams {
		if s.Type == "Video" {
			return s
		}
	}
	return jfStream{}
}

// jfOriginalName describes the file, e.g. "Original (1080p HEVC, mkv, 6.2 Mbps)".
func jfOriginalName(src jfSource) string {
	var parts []string
	if v := jfVideo(src); v.DisplayTitle != "" {
		parts = append(parts, v.DisplayTitle)
	}
	if src.Container != "" {
		parts = append(parts, strings.Split(src.Container, ",")[0])
	}
	if src.Bitrate > 0 {
		parts = append(parts, fmt.Sprintf("%.1f Mbps", float64(src.Bitrate)/1000000))
	}
	if len(parts) == 0 {
		return "Original"
	}
	return "Original (" + strings.Join(parts, ", ") + ")"
}

// jfSubtitles lists the text subtitles of a source, embedded ones included:
// the server extracts them. Picture subtitles (PGS, VobSub) have no text form
// and are left out.
func jfSubtitles(server, itemID string, src jfSource) []sdk.ExtensionBangumiWatchMirrorSubtitle {
	var subs []sdk.ExtensionBangumiWatchMirrorSubtitle
	for _, s := range src.MediaStreams {
		if s.Type != "Subtitle" || !s.IsTextSubtitleStream {
			continue
		}
		format := "srt"
		if s.Codec == "ass" || s.Codec == "ssa" {
			format = "ass"
		}
		title := s.DisplayTitle
		if title == "" {
			title = "Subtitle " + strconv.Itoa(s.Index)
		}
		sub := sdk.ExtensionBangumiWatchMirrorSubtitle{
			Title: title,
			URL: server + "/Videos/" + itemID + "/" + url.PathEscape(src.Id) +
				"/Subtitles/" + strconv.Itoa(s.Index) + "/Stream." + format,
		}
		if s.Language != "" {
			language := s.Language
			sub.Language = &language
		}
		subs = append(subs, sub)
	}
	return subs
}

// jfTranscodeRequest asks for an H.264/AAC HLS stream no wider than q.
func jfTranscodeRequest(sourceID string, q jfQuality) (string, error) {
	profile := map[string]any{
		"MaxStreamingBitrate": q.bitrate,
		"DirectPlayProfiles":  []any{},
		"TranscodingProfiles": []any{map[string]any{
			"Type":             "Video",
			"Context":          "Streaming",
			"Protocol":         "hls",
			"Container":        "ts",
			"VideoCodec":       "h264",
			"AudioCodec":       "aac",
			"MaxAudioChannels": "2",
		}},
		"CodecProfiles": []any{map[string]any{
			"Type": "Video",
			"Conditions": []any{map[string]any{
				"Condition":  "LessThanEqual",
				"Property":   "Width",
				"Value":      strconv.Itoa(q.width),
				"IsRequired": false,
			}},
		}},
	}
	b, err := json.Marshal(map[string]any{
		"MediaSourceId":       sourceID,
		"MaxStreamingBitrate": q.bitrate,
		"SubtitleStreamIndex": -1,
		"EnableDirectPlay":    false,
		"EnableDirectStream":  false,
		"EnableTranscoding":   true,
		"DeviceProfile":       profile,
	})
	return string(b), err
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

func Load() {
	jfRegisterSettings()
}

func Latest(pkg string, page int) ([]sdk.ExtensionListItem, error) {
	q := url.Values{}
	q.Set("includeItemTypes", jfTypes)
	q.Set("sortBy", "DateCreated,SortName")
	q.Set("sortOrder", "Descending")
	return jfList(q, page)
}

func Search(pkg, kw string, page int, filter sdk.Filter) ([]sdk.ExtensionListItem, error) {
	q := url.Values{}
	if kw = strings.TrimSpace(kw); kw != "" {
		q.Set("searchTerm", kw)
	}

	switch sdk.FirstSelection(filter, "type") {
	case "movie":
		q.Set("includeItemTypes", "Movie")
	case "series":
		q.Set("includeItemTypes", "Series")
	case "video":
		q.Set("includeItemTypes", "Video,MusicVideo")
	default:
		q.Set("includeItemTypes", jfTypes)
	}
	if library := sdk.FirstSelection(filter, "library"); library != "" {
		q.Set("parentId", library)
	}
	if genres := sdk.SelectionsOf(filter, "genre"); len(genres) > 0 {
		q.Set("genres", strings.Join(genres, "|"))
	}
	switch sdk.FirstSelection(filter, "status") {
	case "unplayed":
		q.Set("filters", "IsUnplayed")
	case "played":
		q.Set("filters", "IsPlayed")
	case "favorite":
		q.Set("filters", "IsFavorite")
	}
	switch sdk.FirstSelection(filter, "sort") {
	case "added":
		q.Set("sortBy", "DateCreated,SortName")
		q.Set("sortOrder", "Descending")
	case "released":
		q.Set("sortBy", "PremiereDate,SortName")
		q.Set("sortOrder", "Descending")
	case "rating":
		q.Set("sortBy", "CommunityRating,SortName")
		q.Set("sortOrder", "Descending")
	default:
		q.Set("sortBy", "SortName")
	}
	return jfList(q, page)
}

func Detail(pkg, address string) (*sdk.ExtensionDetail, error) {
	id, err := jfItemID(address)
	if err != nil {
		return nil, err
	}
	var it jfItem
	if err := jfCall("GET", "/Items/"+id+"?userId={user}", "", &it); err != nil {
		return nil, err
	}
	server, err := jfServer()
	if err != nil {
		return nil, err
	}
	detail := &sdk.ExtensionDetail{
		Title: it.Name,
		URL:   jfItemURL(server, it.Id),
		Cover: jfCover(server, it),
		Desc:  it.Overview,
		Tags:  it.Genres,
	}
	if it.Type != "Series" {
		detail.Chapters = []sdk.ExtensionEpisodeGroup{{
			Title:    it.Name,
			Episodes: []sdk.ExtensionEpisode{{Name: it.Name, URL: jfItemURL(server, it.Id)}},
		}}
		return detail, nil
	}

	var resp jfItemsResponse
	if err := jfCall("GET", "/Shows/"+id+"/Episodes?userId={user}&isMissing=false", "", &resp); err != nil {
		return nil, fmt.Errorf("load episodes: %w", err)
	}
	var groups []sdk.ExtensionEpisodeGroup
	var episodes []sdk.ExtensionEpisode
	season := ""
	title := ""
	for _, ep := range resp.Items {
		// Episodes arrive in season order.
		if ep.SeasonId != season {
			if len(episodes) > 0 {
				groups = append(groups, sdk.ExtensionEpisodeGroup{Title: title, Episodes: episodes})
			}
			season = ep.SeasonId
			title = ep.SeasonName
			if title == "" {
				title = "Episodes"
			}
			episodes = nil
		}
		episodes = append(episodes, sdk.ExtensionEpisode{Name: jfEpisodeName(ep), URL: jfItemURL(server, ep.Id)})
	}
	if len(episodes) > 0 {
		groups = append(groups, sdk.ExtensionEpisodeGroup{Title: title, Episodes: episodes})
	}
	detail.Chapters = groups
	return detail, nil
}

func Watch(pkg, address string) (*sdk.ExtensionWatch, error) {
	id, err := jfItemID(address)
	if err != nil {
		return nil, err
	}
	var info jfPlaybackInfo
	if err := jfCall("GET", "/Items/"+id+"/PlaybackInfo?userId={user}", "", &info); err != nil {
		return nil, err
	}
	if len(info.MediaSources) == 0 {
		return nil, fmt.Errorf("Jellyfin has no playable file for this item %s", info.ErrorCode)
	}
	server, err := jfServer()
	if err != nil {
		return nil, err
	}
	var groups []sdk.ExtensionMirrorGroup
	for _, src := range info.MediaSources {
		base := jfItemURL(server, id) + "&source=" + url.QueryEscape(src.Id) + "&play="
		var mirrors []sdk.ExtensionMirror
		// A disc folder or image is many files: only the server can play it.
		if src.VideoType == "" || src.VideoType == "VideoFile" {
			mirrors = append(mirrors, sdk.ExtensionMirror{Name: jfOriginalName(src), URL: base + "original"})
		}
		width := jfVideo(src).Width
		for _, q := range jfQualities() {
			if width >= q.minWidth {
				mirrors = append(mirrors, sdk.ExtensionMirror{Name: "Transcoded " + q.name, URL: base + q.name})
			}
		}
		groups = append(groups, sdk.ExtensionMirrorGroup{Title: src.Name, Mirrors: mirrors})
	}
	return &sdk.ExtensionWatch{Groups: groups}, nil
}

func Mirror(pkg, address string) (*sdk.ExtensionBangumiWatchMirror, error) {
	id, err := jfItemID(address)
	if err != nil {
		return nil, err
	}
	sourceID := jfParam(address, "source")
	play := jfParam(address, "play")

	var target jfQuality
	for _, q := range jfQualities() {
		if q.name == play {
			target = q
		}
	}
	method := "GET"
	body := ""
	if target.name != "" {
		method = "POST"
		body, err = jfTranscodeRequest(sourceID, target)
		if err != nil {
			return nil, err
		}
	}
	var info jfPlaybackInfo
	if err := jfCall(method, "/Items/"+id+"/PlaybackInfo?userId={user}", body, &info); err != nil {
		return nil, err
	}
	var src jfSource
	for _, s := range info.MediaSources {
		// Without a source in the address the first one is played.
		if s.Id == sourceID || (sourceID == "" && src.Id == "") {
			src = s
		}
	}
	if src.Id == "" {
		return nil, fmt.Errorf("this version is no longer on the Jellyfin server %s", info.ErrorCode)
	}
	server, err := jfServer()
	if err != nil {
		return nil, err
	}

	mirror := &sdk.ExtensionBangumiWatchMirror{
		Subtitles: jfSubtitles(server, id, src),
		Headers:   map[string]string{"Authorization": jfAuthorization(jfToken)},
	}
	if target.name == "" {
		mirror.Type = sdk.MP4
		mirror.URL = server + "/Videos/" + id + "/stream?static=true&mediaSourceId=" + url.QueryEscape(src.Id)
		return mirror, nil
	}
	if src.TranscodingUrl == "" {
		return nil, fmt.Errorf("the Jellyfin server does not allow transcoding for this account: choose Original")
	}
	mirror.Type = sdk.HLS
	mirror.URL = server + src.TranscodingUrl
	return mirror, nil
}

func CreateFilter(pkg string, filter sdk.Filter) map[string]sdk.FilterDefinition {
	filters := map[string]sdk.FilterDefinition{
		"type": sdk.NewSelect("Type", "").
			Option("movie", "Movies").
			Option("series", "Shows").
			Option("video", "Other videos").Build(),
		"status": sdk.NewSelect("Status", "").
			Option("unplayed", "Unplayed").
			Option("played", "Played").
			Option("favorite", "Favorites").Build(),
		"sort": sdk.NewSelect("Sort by", "name").
			Option("name", "Name").
			Option("added", "Date added").
			Option("released", "Release date").
			Option("rating", "Rating").Build(),
	}

	// Libraries and genres come from the server. Without it the fixed
	// filters above still work.
	var views struct {
		Items []struct {
			Id             string
			Name           string
			CollectionType string
		}
	}
	if jfCall("GET", "/UserViews?userId={user}", "", &views) != nil {
		return filters
	}
	library := sdk.NewSelect("Library", "")
	for _, v := range views.Items {
		switch v.CollectionType {
		case "music", "books", "photos", "playlists", "boxsets", "livetv":
			continue
		}
		library = library.Option(v.Id, v.Name)
	}
	filters["library"] = library.Build()

	var genres jfItemsResponse
	if jfCall("GET", "/Genres?userId={user}&includeItemTypes="+url.QueryEscape(jfTypes), "", &genres) == nil && len(genres.Items) > 0 {
		genre := sdk.NewMultiSelect("Genre", 0, int32(len(genres.Items)))
		for _, g := range genres.Items {
			genre = genre.Option(g.Name, g.Name)
		}
		filters["genre"] = genre.Build()
	}
	return filters
}
