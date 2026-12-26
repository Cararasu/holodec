package web

Static_File :: struct {
	path:         string,
	content_type: string,
	body:         []u8,
}

// All files of the page. They are in the program, so nothing is read from the disk for a request.
@(rodata)
STATIC_FILES := [?]Static_File{
	{"/",           "text/html; charset=utf-8",       #load("static/index.html")},
	{"/app.css",    "text/css; charset=utf-8",        #load("static/app.css")},
	{"/app.js",     "text/javascript; charset=utf-8", #load("static/app.js")},
	{"/code.js",    "text/javascript; charset=utf-8", #load("static/code.js")},
	{"/data.js",    "text/javascript; charset=utf-8", #load("static/data.js")},
	{"/details.js", "text/javascript; charset=utf-8", #load("static/details.js")},
	{"/dom.js",     "text/javascript; charset=utf-8", #load("static/dom.js")},
	{"/drawing.js", "text/javascript; charset=utf-8", #load("static/drawing.js")},
	{"/graph.js",   "text/javascript; charset=utf-8", #load("static/graph.js")},
	{"/icon.png",   "image/png",                      #load("static/icon.png")},
	{"/moves.js",   "text/javascript; charset=utf-8", #load("static/moves.js")},
	{"/place.js",   "text/javascript; charset=utf-8", #load("static/place.js")},
	{"/ssa.js",     "text/javascript; charset=utf-8", #load("static/ssa.js")},
}
