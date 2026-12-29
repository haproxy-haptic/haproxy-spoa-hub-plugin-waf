package main

import (
	"net/url"
	"regexp"
	"strings"
)

// The client chooses the names of arguments, cookies, headers and form parts,
// so a name can be request content. Keep the rules equal to those in
// src/rust_backend/transaction/field_name.rs; src/matched_var_tests.rs runs the
// same requests through both.

// withheldName stands in for a name that is not reported. A reported name never contains "<".
const withheldName = "<withheld>"

const maxNameBytes = 100

// plainName accepts words joined by dots or brackets ("filter[name]",
// "json.user.id") with at most three digits each, as tokens and account numbers
// have more. Names from XML bodies may also hold "ns:element" and "@attribute".
var plainName = regexp.MustCompile(`^(?:[A-Za-z_$][A-Za-z_-]*(?:[0-9][A-Za-z_-]*){0,3}(?:[.\[\]]+\$?[A-Za-z_-]*(?:[0-9][A-Za-z_-]*){0,3})*|xml(?:[.:]@?[A-Za-z_-]*(?:[0-9][A-Za-z_-]*){0,3})+)$`)

// requestText is the request as the client wrote it. The engine no longer tells
// "?name" from "?name=" once a rule's transformations ran on the value.
type requestText struct {
	uri     string
	headers []headerPair
	body    []byte
}

type nameSet map[string]struct{}

// addBare adds the names in text that have no value. A value of only "=" is
// none either: base64 ends like that.
func (s nameSet) addBare(text, separator string) {
	for pair := range strings.SplitSeq(text, separator) {
		name, value, _ := strings.Cut(trimUnprintable(pair), "=")
		if strings.Trim(value, "=") != "" {
			continue
		}
		// A name with an invalid escape keeps its "%", which plainName rejects.
		if name, err := url.QueryUnescape(name); err == nil {
			s[strings.ToLower(trimUnprintable(name))] = struct{}{}
		}
	}
}

func (s nameSet) has(name string) bool {
	_, ok := s[strings.ToLower(name)]
	return ok
}

// trimUnprintable trims at least what either engine trims around a cookie.
func trimUnprintable(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r <= ' ' || r > '~' })
}

// bareNames holds the arguments and cookies a request names without a value.
type bareNames struct {
	args, cookies nameSet
}

func newBareNames(request *requestText) bareNames {
	bare := bareNames{args: nameSet{}, cookies: nameSet{}}
	uri, _, _ := strings.Cut(request.uri, "#")
	_, query, _ := strings.Cut(uri, "?")
	bare.args.addBare(query, "&")
	// Whatever its content type: a policy can choose the form parser for any body.
	bare.args.addBare(string(request.body), "&")
	for _, h := range request.headers {
		if strings.EqualFold(h.key, "Cookie") {
			bare.cookies.addBare(h.value, ";")
		}
	}
	return bare
}

// reportedField names a matched field without repeating request content.
func (b bareNames) reportedField(collection, name string) string {
	switch {
	case name == "":
		return collection
	case collection == "XML":
		if strings.Contains(name, "@") {
			return "XML://@*"
		}
		return "XML:/*"
	case collection == "FILES_SIZES", // Coraza keys it by the client's filename.
		len(name) > maxNameBytes,
		!plainName.MatchString(name),
		strings.HasPrefix(collection, "ARGS") && b.args.has(name),
		strings.HasPrefix(collection, "REQUEST_COOKIES") && b.cookies.has(name):
		name = withheldName
	}
	return collection + ":" + name
}
