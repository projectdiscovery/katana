package utils

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

// asmxWSDL is shaped like the WSDL an ASP.NET .asmx service serves at ?wsdl,
// with SOAP 1.1, SOAP 1.2 and HTTP GET bindings.
const asmxWSDL = `<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/" xmlns:s="http://www.w3.org/2001/XMLSchema" xmlns:tns="http://tempuri.org/" targetNamespace="http://tempuri.org/" xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">
  <wsdl:types>
    <s:schema elementFormDefault="qualified" targetNamespace="http://tempuri.org/">
      <s:import schemaLocation="Types.xsd" namespace="http://tempuri.org/types"/>
    </s:schema>
  </wsdl:types>
  <wsdl:portType name="OrdersSoap">
    <wsdl:operation name="GetOrder"><wsdl:input message="tns:GetOrderSoapIn"/></wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="OrdersHttpGet" type="tns:OrdersHttpGet">
    <http:binding verb="GET"/>
    <wsdl:operation name="GetOrder"><http:operation location="/GetOrder"/></wsdl:operation>
    <wsdl:operation name="ListOrders"><http:operation location="/ListOrders"/></wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="Orders">
    <wsdl:port name="OrdersSoap" binding="tns:OrdersSoap"><soap:address location="https://shop.example/svc/Orders.asmx"/></wsdl:port>
    <wsdl:port name="OrdersSoap12" binding="tns:OrdersSoap12"><soap12:address location="https://shop.example/svc/Orders.asmx"/></wsdl:port>
    <wsdl:port name="OrdersHttpGet" binding="tns:OrdersHttpGet"><http:address location="https://shop.example/svc/Orders.asmx"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>`

// wcfWSDL is shaped like a WCF .svc?wsdl, which splits its messages and types
// into further documents it imports.
const wcfWSDL = `<?xml version="1.0" encoding="utf-8"?>
<wsdl:definitions name="Billing" targetNamespace="http://tempuri.org/" xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">
  <wsdl:import namespace="http://billing.example/" location="https://billing.example/Billing.svc?wsdl=wsdl0"/>
  <wsdl:types>
    <xsd:schema targetNamespace="http://tempuri.org/Imports" xmlns:xsd="http://www.w3.org/2001/XMLSchema">
      <xsd:import schemaLocation="https://billing.example/Billing.svc?xsd=xsd0" namespace="http://billing.example/"/>
      <xsd:include schemaLocation="common.xsd"/>
    </xsd:schema>
  </wsdl:types>
  <wsdl:service name="Billing">
    <wsdl:port name="BasicHttpBinding_IBilling" binding="i0:BasicHttpBinding_IBilling"><soap:address location="https://billing.example/Billing.svc"/></wsdl:port>
  </wsdl:service>
</wsdl:definitions>`

func TestWSDLLocations(t *testing.T) {
	t.Run("asmx", func(t *testing.T) {
		locations, ok := WSDLLocations(asmxWSDL)
		require.True(t, ok)
		require.Equal(t, []string{
			"Types.xsd",
			"https://shop.example/svc/Orders.asmx",
			"https://shop.example/svc/Orders.asmx/GetOrder",
			"https://shop.example/svc/Orders.asmx/ListOrders",
		}, locations)
	})

	t.Run("wcf imports", func(t *testing.T) {
		locations, ok := WSDLLocations(wcfWSDL)
		require.True(t, ok)
		require.Equal(t, []string{
			"https://billing.example/Billing.svc?wsdl=wsdl0",
			"https://billing.example/Billing.svc?xsd=xsd0",
			"common.xsd",
			"https://billing.example/Billing.svc",
		}, locations)
	})

	t.Run("an operation joins only the address of a port that uses its binding", func(t *testing.T) {
		body := `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/">` +
			`<wsdl:binding name="A" type="tns:A"><wsdl:operation name="GetA"><http:operation location="/GetA"/></wsdl:operation></wsdl:binding>` +
			`<wsdl:binding name="B" type="tns:B"><wsdl:operation name="GetB"><http:operation location="/GetB"/></wsdl:operation></wsdl:binding>` +
			`<wsdl:service name="S">` +
			`<wsdl:port name="PA" binding="tns:A"><http:address location="https://x.example/a"/></wsdl:port>` +
			`<wsdl:port name="PB" binding="tns:B"><http:address location="https://x.example/b"/></wsdl:port>` +
			`<wsdl:port name="PA2" binding="A"><http:address location="https://x.example/a2"/></wsdl:port>` +
			`</wsdl:service></wsdl:definitions>`
		locations, ok := WSDLLocations(body)
		require.True(t, ok)
		require.Equal(t, []string{
			"https://x.example/a", "https://x.example/b", "https://x.example/a2",
			"https://x.example/a/GetA", "https://x.example/b/GetB", "https://x.example/a2/GetA",
		}, locations)
	})

	t.Run("wsdl 2.0", func(t *testing.T) {
		body := `<description xmlns="http://www.w3.org/ns/wsdl" targetNamespace="http://x.example/"><service name="S" interface="tns:I"><endpoint name="E" binding="tns:B" address="https://x.example/soap"/></service></description>`
		locations, ok := WSDLLocations(body)
		require.True(t, ok)
		require.Equal(t, []string{"https://x.example/soap"}, locations)
	})

	t.Run("wsdl 2.0 http operations and imports", func(t *testing.T) {
		body := `<description xmlns="http://www.w3.org/ns/wsdl" xmlns:tns="http://x.example/" xmlns:whttp="http://www.w3.org/ns/wsdl/http" xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="http://x.example/">` +
			`<import namespace="http://other.example/" location="Other.wsdl"/>` +
			`<types><xs:schema><xs:include schemaLocation="Types.xsd"/></xs:schema></types>` +
			`<binding name="HTTPBinding" interface="tns:I" type="http://www.w3.org/ns/wsdl/http">` +
			`<operation ref="tns:Get" whttp:location="/Get"/>` +
			`<operation ref="tns:List" whttp:location="List"/>` +
			`</binding>` +
			`<service name="S" interface="tns:I"><endpoint name="E" binding="tns:HTTPBinding" address="https://x.example/svc"/></service>` +
			`</description>`
		locations, ok := WSDLLocations(body)
		require.True(t, ok)
		require.Equal(t, []string{
			"Other.wsdl",
			"Types.xsd",
			"https://x.example/svc",
			"https://x.example/Get",
			"https://x.example/List",
		}, locations)
	})

	t.Run("wsdl 1.1 http operations keep encoded slashes", func(t *testing.T) {
		require.Equal(t, "https://x.example/a%2Fb/Get%2FOne?k=v", joinWSDLHTTPLocation("https://x.example/a%2Fb?k=v", "/Get%2FOne"))
	})

	t.Run("xsd redefine names a schema", func(t *testing.T) {
		locations, ok := WSDLLocations(`<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"><xs:redefine schemaLocation="Base.xsd"/></xs:schema>`)
		require.True(t, ok)
		require.Equal(t, []string{"Base.xsd"}, locations)
		locations, ok = WSDLLocations(`<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:xs="http://www.w3.org/2001/XMLSchema"><types><xs:schema><xs:redefine schemaLocation="Inline.xsd"/></xs:schema></types></definitions>`)
		require.True(t, ok)
		require.Equal(t, []string{"Inline.xsd"}, locations)
	})

	t.Run("declared charsets are decoded", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			body        string
			contentType string
			expected    string
			decode      bool
		}{
			{
				name: "iso-8859-1",
				body: "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>" +
					`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" name="Caf` + "\xe9" + `">` +
					`<wsdl:service name="S"><wsdl:port name="P"><soap:address xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" location="https://shop.example/caf` + "\xe9" + `"/></wsdl:port></wsdl:service>` +
					`</wsdl:definitions>`,
				contentType: "text/xml; charset=ISO-8859-1",
				expected:    "https://shop.example/café",
			},
			{
				name: "us-ascii",
				body: "<?xml version=\"1.0\" encoding=\"US-ASCII\"?>" +
					`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/">` +
					`<wsdl:service name="S"><wsdl:port name="P"><soap:address xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" location="https://shop.example/svc/Orders.asmx"/></wsdl:port></wsdl:service>` +
					`</wsdl:definitions>`,
				expected: "https://shop.example/svc/Orders.asmx",
			},
			{
				name: "utf-16 through response decoding",
				body: "<?xml version=\"1.0\" encoding=\"utf-16\"?>" +
					`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">` +
					`<wsdl:service name="S"><wsdl:port name="P"><soap:address location="https://shop.example/svc/Orders.asmx"/></wsdl:port></wsdl:service></wsdl:definitions>`,
				contentType: "text/xml; charset=utf-16",
				expected:    "https://shop.example/svc/Orders.asmx",
				decode:      true,
			},
			{
				name: "iso-8859-1 through response decoding",
				body: "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>" +
					`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">` +
					`<wsdl:service name="S"><wsdl:port name="P"><soap:address location="https://shop.example/caf` + "\xe9" + `"/></wsdl:port></wsdl:service></wsdl:definitions>`,
				contentType: "text/xml; charset=ISO-8859-1",
				expected:    "https://shop.example/café",
				decode:      true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				body := tc.body
				if strings.Contains(tc.contentType, "utf-16") {
					body = encodeUTF16LE(body)
				}
				if tc.decode {
					body = DecodeTextBody(body, tc.contentType)
				}
				locations, ok := WSDLLocations(body)
				require.True(t, ok)
				require.Equal(t, []string{tc.expected}, locations)
			})
		}
	})

	t.Run("standalone schema imports", func(t *testing.T) {
		body := `<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="http://x.example/types">` +
			`<xs:import namespace="http://x.example/other" schemaLocation="other.xsd"/>` +
			`<xs:include schemaLocation="common.xsd"/>` +
			`</xs:schema>`
		locations, ok := WSDLLocations(body)
		require.True(t, ok)
		require.Equal(t, []string{"other.xsd", "common.xsd"}, locations)
	})

	t.Run("http operations keep the address query and fragment", func(t *testing.T) {
		body := func(address string) string {
			return `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/">` +
				`<wsdl:binding name="B" type="tns:B"><wsdl:operation name="Get"><http:operation location="/Get"/></wsdl:operation></wsdl:binding>` +
				`<wsdl:service name="S"><wsdl:port name="P" binding="tns:B"><http:address location="` + address + `"/></wsdl:port></wsdl:service>` +
				`</wsdl:definitions>`
		}
		locations, ok := WSDLLocations(body("https://api.example/svc?key=abc"))
		require.True(t, ok)
		require.Equal(t, []string{
			"https://api.example/svc?key=abc",
			"https://api.example/svc/Get?key=abc",
		}, locations)

		locations, ok = WSDLLocations(body("https://api.example/svc#v1"))
		require.True(t, ok)
		require.Equal(t, []string{
			"https://api.example/svc#v1",
			"https://api.example/svc/Get#v1",
		}, locations)

		locations, ok = WSDLLocations(body("https://api.example/svc/?key=abc"))
		require.True(t, ok)
		require.Equal(t, []string{
			"https://api.example/svc/?key=abc",
			"https://api.example/svc/Get?key=abc",
		}, locations)
	})

	t.Run("query only operation keeps the address path", func(t *testing.T) {
		body := `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/">` +
			`<wsdl:binding name="B" type="tns:B"><wsdl:operation name="Get"><http:operation location="?op=Get"/></wsdl:operation></wsdl:binding>` +
			`<wsdl:service name="S"><wsdl:port name="P" binding="tns:B"><http:address location="https://api.example/Orders.asmx"/></wsdl:port></wsdl:service>` +
			`</wsdl:definitions>`
		locations, ok := WSDLLocations(body)
		require.True(t, ok)
		require.Equal(t, []string{
			"https://api.example/Orders.asmx",
			"https://api.example/Orders.asmx?op=Get",
		}, locations)
	})

	t.Run("http operation pairs are bounded", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/">`)
		b.WriteString(`<wsdl:binding name="B">`)
		for i := 0; i < 120; i++ {
			fmt.Fprintf(&b, `<wsdl:operation name="Op%d"><http:operation location="/op%d"/></wsdl:operation>`, i, i)
		}
		b.WriteString(`</wsdl:binding><wsdl:service name="S">`)
		for i := 0; i < 120; i++ {
			fmt.Fprintf(&b, `<wsdl:port name="P%d" binding="tns:B"><http:address location="https://x.example/a%d"/></wsdl:port>`, i, i)
		}
		b.WriteString(`</wsdl:service></wsdl:definitions>`)
		locations, ok := WSDLLocations(b.String())
		require.True(t, ok)
		require.Len(t, locations, 120+maxWSDLHTTPOperationPairs)
	})

	t.Run("empty operation entries count toward the pair cap", func(t *testing.T) {
		var b strings.Builder
		b.WriteString(`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/">`)
		b.WriteString(`<wsdl:binding name="B">`)
		for i := 0; i < maxWSDLHTTPOperationPairs; i++ {
			b.WriteString(`<wsdl:operation name="Empty"><http:operation location=""/></wsdl:operation>`)
		}
		b.WriteString(`<wsdl:operation name="Late"><http:operation location="/late"/></wsdl:operation>`)
		b.WriteString(`</wsdl:binding><wsdl:service name="S">`)
		b.WriteString(`<wsdl:port name="P" binding="tns:B"><http:address location="https://x.example/a"/></wsdl:port>`)
		b.WriteString(`</wsdl:service></wsdl:definitions>`)
		locations, ok := WSDLLocations(b.String())
		require.True(t, ok)
		require.Equal(t, []string{"https://x.example/a"}, locations)
	})

	t.Run("http operation output bytes are bounded", func(t *testing.T) {
		longOperation := strings.Repeat("a", 3<<20)
		body := `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:http="http://schemas.xmlsoap.org/wsdl/http/">` +
			`<wsdl:binding name="B"><wsdl:operation name="One"><http:operation location="` + longOperation + `1"/></wsdl:operation>` +
			`<wsdl:operation name="Two"><http:operation location="` + longOperation + `2"/></wsdl:operation></wsdl:binding>` +
			`<wsdl:service name="S"><wsdl:port name="P" binding="tns:B"><http:address location="https://x.example/a"/></wsdl:port></wsdl:service>` +
			`</wsdl:definitions>`
		locations, ok := WSDLLocations(body)
		require.True(t, ok)
		require.Len(t, locations, 2)
	})

	t.Run("repeated encoding declarations do not reread the body", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 1000; i++ {
			b.WriteString(`<?xml encoding="ISO-8859-1"?>`)
		}
		b.WriteString(`<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"><wsdl:service name="S"><wsdl:port name="P"><soap:address xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" location="https://shop.example/svc/Orders.asmx"/></wsdl:port></wsdl:service></wsdl:definitions>`)
		body := b.String()
		var locations []string
		var ok bool
		allocs := testing.AllocsPerRun(1, func() {
			locations, ok = WSDLLocations(body)
		})
		require.True(t, ok)
		require.Equal(t, []string{"https://shop.example/svc/Orders.asmx"}, locations)
		require.Less(t, allocs, 5000.0)
	})

	t.Run("other xml is not wsdl", func(t *testing.T) {
		_, ok := WSDLLocations(`<?xml version="1.0"?><definitions><address location="/x"/></definitions>`)
		require.False(t, ok)
		_, ok = WSDLLocations(`<html><body>wsdl definitions</body></html>`)
		require.False(t, ok)
		_, ok = WSDLLocations(`<root xmlns:xsd="http://www.w3.org/2001/XMLSchema"><xsd:import schemaLocation="x.xsd"/></root>`)
		require.False(t, ok)
	})
}

func encodeUTF16LE(s string) string {
	units := utf16.Encode([]rune(s))
	buf := make([]byte, 2+len(units)*2)
	buf[0], buf[1] = 0xff, 0xfe
	for i, unit := range units {
		buf[2+i*2] = byte(unit)
		buf[3+i*2] = byte(unit >> 8)
	}
	return string(buf)
}
