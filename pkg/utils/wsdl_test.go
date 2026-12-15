package utils

import (
	"testing"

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

	t.Run("other xml is not wsdl", func(t *testing.T) {
		_, ok := WSDLLocations(`<?xml version="1.0"?><definitions><address location="/x"/></definitions>`)
		require.False(t, ok)
		_, ok = WSDLLocations(`<html><body>wsdl definitions</body></html>`)
		require.False(t, ok)
	})
}
