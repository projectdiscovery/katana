package utils

import (
	"encoding/xml"
	"io"
	"net/url"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html/charset"
)

const (
	wsdl11Namespace   = "http://schemas.xmlsoap.org/wsdl/"
	wsdl20Namespace   = "http://www.w3.org/ns/wsdl"
	xsdNamespace      = "http://www.w3.org/2001/XMLSchema"
	wsdlHTTPBinding   = "http://schemas.xmlsoap.org/wsdl/http/"
	wsdl20HTTPBinding = "http://www.w3.org/ns/wsdl/http"

	// maxWSDLHTTPOperationPairs bounds the cross product of HTTP addresses and
	// the operations of their binding. maxWSDLHTTPOperationBytes bounds the
	// total size of the URLs it produces, so a long address cannot be copied
	// into every operation.
	maxWSDLHTTPOperationPairs = 10000
	maxWSDLHTTPOperationBytes = 4 << 20
)

// wsdlAddressNamespaces are the bindings whose address element names the URL a
// service answers on.
var wsdlAddressNamespaces = map[string]bool{
	"http://schemas.xmlsoap.org/wsdl/soap/":   true,
	"http://schemas.xmlsoap.org/wsdl/soap12/": true,
	wsdlHTTPBinding: true,
}

// IsSOAPServicePath reports whether path names an ASP.NET (.asmx) or WCF
// (.svc) service that may answer with a WSDL description.
func IsSOAPServicePath(path string) bool {
	path = strings.ToLower(path)
	return strings.HasSuffix(path, ".asmx") || strings.HasSuffix(path, ".svc")
}

// WSDLLocations returns the URLs a WSDL or XML schema document names: the
// addresses of its services, the WSDL and schema documents it imports, and for
// an HTTP binding the URL of each operation. Relative locations are returned
// as written, to be resolved against the document. It reports false when body
// is not WSDL or a schema.
func WSDLLocations(body string) (locations []string, ok bool) {
	if !strings.Contains(body, wsdl11Namespace) && !strings.Contains(body, wsdl20Namespace) && !strings.Contains(body, xsdNamespace) {
		return nil, false
	}
	seen := map[string]bool{}
	add := func(location string) {
		location = strings.TrimSpace(location)
		if location != "" && !seen[location] {
			seen[location] = true
			locations = append(locations, location)
		}
	}
	// an http:operation location is relative to the http:address of each port
	// that uses its binding, and the ports come after the bindings
	type httpAddress struct{ binding, location string }
	var httpAddresses []httpAddress
	httpOperations := map[string][]string{}
	var binding, portBinding string
	wsdl20 := false

	// The engine decodes textual responses to UTF-8 before parsing them, so
	// a declaration that still names its original charset must not decode
	// the body again. Raw non-UTF-8 bytes are not valid UTF-8 and decode as
	// declared.
	utf8Body := utf8.ValidString(body)
	decoded := false
	decoder := xml.NewDecoder(strings.NewReader(body))
	decoder.Strict = false
	decoder.CharsetReader = func(label string, input io.Reader) (io.Reader, error) {
		if utf8Body || decoded {
			return input, nil
		}
		decoded = true
		return charset.NewReaderLabel(label, input)
	}
	root := true
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		if end, isEnd := token.(xml.EndElement); isEnd && (end.Name.Space == wsdl11Namespace || end.Name.Space == wsdl20Namespace) {
			switch end.Name.Local {
			case "binding":
				binding = ""
			case "port":
				portBinding = ""
			}
			continue
		}
		element, isStart := token.(xml.StartElement)
		if !isStart {
			continue
		}
		name := element.Name
		if root {
			root = false
			isWSDL11 := name.Local == "definitions" && name.Space == wsdl11Namespace
			isWSDL20 := name.Local == "description" && name.Space == wsdl20Namespace
			wsdl20 = isWSDL20
			isXSD := name.Local == "schema" && name.Space == xsdNamespace
			if !isWSDL11 && !isWSDL20 && !isXSD {
				return nil, false
			}
			ok = true
			continue
		}
		switch {
		case name.Local == "binding" && (name.Space == wsdl11Namespace || name.Space == wsdl20Namespace):
			binding = xmlAttr(element, "name")
		case name.Local == "port" && name.Space == wsdl11Namespace:
			portBinding = localName(xmlAttr(element, "binding"))
		case name.Local == "address" && wsdlAddressNamespaces[name.Space]:
			location := xmlAttr(element, "location")
			if name.Space == wsdlHTTPBinding {
				httpAddresses = append(httpAddresses, httpAddress{binding: portBinding, location: location})
			}
			add(location)
		case name.Local == "operation" && name.Space == wsdlHTTPBinding:
			httpOperations[binding] = append(httpOperations[binding], xmlAttr(element, "location"))
		case name.Local == "operation" && name.Space == wsdl20Namespace && binding != "":
			httpOperations[binding] = append(httpOperations[binding], xmlAttrNS(element, wsdl20HTTPBinding, "location"))
		case name.Local == "operation" && name.Space == wsdl20HTTPBinding:
			httpOperations[binding] = append(httpOperations[binding], xmlAttr(element, "location"))
		case name.Local == "import" && name.Space == wsdl11Namespace:
			add(xmlAttr(element, "location"))
		case name.Local == "redefine" && name.Space == xsdNamespace:
			add(xmlAttr(element, "schemaLocation"))
		case (name.Local == "import" || name.Local == "include") && (name.Space == xsdNamespace || name.Space == wsdl20Namespace):
			add(xmlAttr(element, "schemaLocation"))
			add(xmlAttr(element, "location"))
		case name.Local == "endpoint" && name.Space == wsdl20Namespace:
			location := xmlAttr(element, "address")
			if location != "" {
				httpAddresses = append(httpAddresses, httpAddress{binding: localName(xmlAttr(element, "binding")), location: location})
			}
			add(location)
		}
	}
	pairs := 0
	operationBytes := 0
	for _, address := range httpAddresses {
		if address.location == "" {
			continue
		}
		for _, operation := range httpOperations[address.binding] {
			if pairs >= maxWSDLHTTPOperationPairs {
				return locations, ok
			}
			pairs++
			if operation == "" {
				continue
			}
			join := joinWSDLHTTPLocation
			if wsdl20 {
				join = resolveWSDLHTTPLocation
			}
			joined := join(address.location, operation)
			if operationBytes+len(joined) > maxWSDLHTTPOperationBytes {
				return locations, ok
			}
			operationBytes += len(joined)
			add(joined)
		}
	}
	return locations, ok
}

// joinWSDLHTTPLocation appends an operation's path to the HTTP address of its
// port, keeping the address's query and fragment in their own URL parts.
func joinWSDLHTTPLocation(address, operation string) string {
	address = strings.TrimSpace(address)
	operation = strings.TrimSpace(operation)
	if address == "" || operation == "" {
		return ""
	}
	base, err := url.Parse(address)
	if err != nil {
		return strings.TrimSuffix(address, "/") + "/" + strings.TrimPrefix(operation, "/")
	}
	rel, err := url.Parse(operation)
	if err != nil {
		base.Path = strings.TrimSuffix(base.Path, "/") + "/" + strings.TrimPrefix(operation, "/")
		base.RawPath = ""
		return base.String()
	}
	if rel.Path != "" {
		// joined escaped, so an encoded slash such as %2F stays in its segment
		escaped := strings.TrimSuffix(base.EscapedPath(), "/") + "/" + strings.TrimPrefix(rel.EscapedPath(), "/")
		if unescaped, err := url.PathUnescape(escaped); err == nil {
			base.Path, base.RawPath = unescaped, escaped
		}
	}
	if rel.RawQuery != "" {
		if base.RawQuery != "" {
			base.RawQuery += "&" + rel.RawQuery
		} else {
			base.RawQuery = rel.RawQuery
		}
	}
	if rel.Fragment != "" {
		base.Fragment = rel.Fragment
	}
	return base.String()
}

// resolveWSDLHTTPLocation resolves a WSDL 2.0 whttp:location against the
// endpoint address as a URI reference, as WSDL 2.0 Adjuncts section 6.4.6
// defines it, so "/Get" replaces the address path instead of extending it.
func resolveWSDLHTTPLocation(address, operation string) string {
	address = strings.TrimSpace(address)
	operation = strings.TrimSpace(operation)
	if address == "" || operation == "" {
		return ""
	}
	base, err := url.Parse(address)
	if err != nil {
		return ""
	}
	rel, err := url.Parse(operation)
	if err != nil {
		return ""
	}
	return base.ResolveReference(rel).String()
}

// localName drops the namespace prefix of a QName such as tns:OrdersSoap.
func localName(qname string) string {
	if _, local, found := strings.Cut(qname, ":"); found {
		return local
	}
	return qname
}

func xmlAttr(element xml.StartElement, local string) string {
	for _, attr := range element.Attr {
		if attr.Name.Local == local {
			return attr.Value
		}
	}
	return ""
}

func xmlAttrNS(element xml.StartElement, space, local string) string {
	for _, attr := range element.Attr {
		if attr.Name.Space == space && attr.Name.Local == local {
			return attr.Value
		}
	}
	return ""
}
