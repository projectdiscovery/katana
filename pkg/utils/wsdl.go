package utils

import (
	"encoding/xml"
	"strings"
)

const (
	wsdl11Namespace = "http://schemas.xmlsoap.org/wsdl/"
	wsdl20Namespace = "http://www.w3.org/ns/wsdl"
	xsdNamespace    = "http://www.w3.org/2001/XMLSchema"
	wsdlHTTPBinding = "http://schemas.xmlsoap.org/wsdl/http/"
)

// wsdlAddressNamespaces are the bindings whose address element names the URL a
// service answers on.
var wsdlAddressNamespaces = map[string]bool{
	"http://schemas.xmlsoap.org/wsdl/soap/":   true,
	"http://schemas.xmlsoap.org/wsdl/soap12/": true,
	wsdlHTTPBinding: true,
}

// WSDLLocations returns the URLs a WSDL document names: the addresses of its
// services, the WSDL and schema documents it imports, and for an HTTP binding
// the URL of each operation. Relative locations are returned as written, to be
// resolved against the document. It reports false when body is not WSDL.
func WSDLLocations(body string) (locations []string, ok bool) {
	if !strings.Contains(body, wsdl11Namespace) && !strings.Contains(body, wsdl20Namespace) {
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

	decoder := xml.NewDecoder(strings.NewReader(body))
	decoder.Strict = false
	root := true
	for {
		token, err := decoder.Token()
		if err != nil {
			break
		}
		if end, isEnd := token.(xml.EndElement); isEnd && end.Name.Space == wsdl11Namespace {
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
			if !isWSDL11 && !isWSDL20 {
				return nil, false
			}
			ok = true
			continue
		}
		switch {
		case name.Local == "binding" && name.Space == wsdl11Namespace:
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
		case name.Local == "import" && name.Space == wsdl11Namespace:
			add(xmlAttr(element, "location"))
		case (name.Local == "import" || name.Local == "include") && (name.Space == xsdNamespace || name.Space == wsdl20Namespace):
			add(xmlAttr(element, "schemaLocation"))
			add(xmlAttr(element, "location"))
		case name.Local == "endpoint" && name.Space == wsdl20Namespace:
			add(xmlAttr(element, "address"))
		}
	}
	for _, address := range httpAddresses {
		if address.location == "" {
			continue
		}
		for _, operation := range httpOperations[address.binding] {
			if operation != "" {
				add(strings.TrimSuffix(address.location, "/") + "/" + strings.TrimPrefix(operation, "/"))
			}
		}
	}
	return locations, ok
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
