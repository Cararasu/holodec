package web

Static_File :: struct {
	path:         string,
	content_type: string,
	body:         []u8,
}

// All files of the page. They are in the program, so nothing is read from the disk for a request.
@(rodata)
STATIC_FILES := [?]Static_File{
	{"/",        "text/html; charset=utf-8",       #load("static/index.html")},
	{"/app.css", "text/css; charset=utf-8",        #load("static/app.css")},
	{"/app.js",  "text/javascript; charset=utf-8", #load("static/app.js")},
}
