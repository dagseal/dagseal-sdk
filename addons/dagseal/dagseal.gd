# DagSeal Cloud client for Godot 4 — v1.0.0 (beta) — https://dagseal.com/sdk
# Enable the plugin (Project > Project Settings > Plugins > DagSeal); it adds the "DagSeal" autoload.
#
#   DagSeal.configure("https://cloud.dagseal.com", "dsk_...")   # keep the key on a trusted server/build
#   DagSeal.result_registered.connect(func(r): leaderboard.set_proof(r.code, r.link))
#   DagSeal.request_failed.connect(func(err): push_error(err))
#   DagSeal.register_result("Race X", player_id, {"time": 61.204}, "user://replays/last.replay")
#
#   # Free check of a code, no key needed:
#   DagSeal.verified.connect(func(v): print(v.verdict))      # "authentic", "expired", "revoked", "blocked", "not_found"
#   DagSeal.verify("DS-B385-1BB0-DB8A-A2FF")
#
# The replay file never leaves the machine: only its SHA-256 fingerprint is sent.
extends Node

signal result_registered(result: Dictionary)   # {code, link, manifest, hash, txHash, txUrl}
signal verified(verification: Dictionary)      # {verdict, record, link, txUrl, ...}
signal request_failed(error: String)

const VERSION := "1.0.0"
var cloud_url := "https://cloud.dagseal.com"
var api_key := ""

func configure(url: String, key: String) -> void:
	cloud_url = url.rstrip("/")
	api_key = key

## SHA-256 of a file as 64 hex characters ("" if the file cannot be read).
static func sha256_file(path: String) -> String:
	if not FileAccess.file_exists(path):
		return ""
	var ctx := HashingContext.new()
	ctx.start(HashingContext.HASH_SHA256)
	var f := FileAccess.open(path, FileAccess.READ)
	while f.get_position() < f.get_length():
		ctx.update(f.get_buffer(65536))
	return ctx.finish().hex_encode()

## "ds-b3851bb0db8aa2ff" -> "DS-B385-1BB0-DB8A-A2FF" ("" if it is not a code).
static func format_code(code: String) -> String:
	var c := code.strip_edges().to_upper().trim_prefix("DS")
	var hex := ""
	for ch in c:
		if "0123456789ABCDEF".contains(ch):
			hex += ch
	if hex.length() != 16:
		return ""
	return "DS-%s-%s-%s-%s" % [hex.substr(0, 4), hex.substr(4, 4), hex.substr(8, 4), hex.substr(12, 4)]

## Registers a game result. score can be a number, text or Dictionary. replay_path may be "".
func register_result(game: String, player: String, score = null, replay_path: String = "", mode: String = "") -> void:
	if api_key == "":
		request_failed.emit("DagSeal: call configure(url, api_key) first")
		return
	if game == "" or player == "":
		request_failed.emit("DagSeal: game and player are required")
		return
	var body := {"game": game, "player": player}
	if score != null:
		body["score"] = score
	if replay_path != "":
		var h := sha256_file(replay_path)
		if h == "":
			request_failed.emit("DagSeal: cannot read the replay file " + replay_path)
			return
		body["replaySha256"] = h
	if mode != "":
		body["mode"] = mode
	_request("/v1/results", HTTPClient.METHOD_POST, JSON.stringify(body), true, func(code, data):
		if code == 200 or code == 202:
			result_registered.emit(data)
		else:
			request_failed.emit(_error_text(code, data)))

## Free check of a DS-… code. No API key needed.
func verify(code: String) -> void:
	var c := format_code(code)
	if c == "":
		request_failed.emit("DagSeal: not a DS-… code")
		return
	_request("/v1/verify?code=" + c.uri_encode(), HTTPClient.METHOD_GET, "", false, func(status, data):
		if status == 200:
			verified.emit(data)
		else:
			request_failed.emit(_error_text(status, data)))

func _error_text(status: int, data) -> String:
	if data is Dictionary:
		return "DagSeal: " + str(data.get("message", data.get("error", "HTTP %d" % status)))
	return "DagSeal: HTTP %d" % status

func _request(path: String, method: int, body: String, with_key: bool, done: Callable) -> void:
	var http := HTTPRequest.new()
	add_child(http)
	var headers := PackedStringArray(["content-type: application/json"])
	if with_key:
		headers.append("x-api-key: " + api_key)
	http.request_completed.connect(func(result, status, _h, bytes):
		http.queue_free()
		if result != HTTPRequest.RESULT_SUCCESS:
			request_failed.emit("DagSeal: no connection to " + cloud_url)
			return
		var data = JSON.parse_string(bytes.get_string_from_utf8())
		done.call(status, data if data != null else {}))
	var err := http.request(cloud_url + path, headers, method, body)
	if err != OK:
		http.queue_free()
		request_failed.emit("DagSeal: request error %d" % err)
