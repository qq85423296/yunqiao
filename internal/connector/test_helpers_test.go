package connector

import (
	"net/http"

	"yunqiao/internal/protocol"
)

func fakeExchangeResponse() protocol.ExchangeResponse {
	credentials := validCredentials()
	return protocol.ExchangeResponse{
		DeviceID:         credentials.DeviceID,
		ControlToken:     credentials.ControlToken,
		DataToken:        credentials.DataToken,
		RelayInstance:    credentials.RelayInstance,
		DesiredRevision:  credentials.DesiredRevision,
		ObservedRevision: credentials.ObservedRevision,
		ManagerURL:       credentials.ManagerURL,
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}
