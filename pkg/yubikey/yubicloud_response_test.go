package yubikey

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	replyRawKey = "my-api-key-bytes"
	replyOTP    = "ccccccbdefgh"
)

// validateAgainst runs one HTTPValidator exchange with a server that signs its
// reply. alter changes the reply before it is signed, and alterSigned after.
// suffix is appended to the server's URL to form the endpoint.
func validateAgainst(t *testing.T, suffix string, check func(*http.Request), alter, alterSigned func(url.Values)) error {
	t.Helper()
	server := replyServer(t, check, alter, alterSigned)
	defer server.Close()

	key := sealed(t, base64.StdEncoding.EncodeToString([]byte(replyRawKey)))
	validator := NewHTTPValidator(server.Client(), server.URL+suffix)
	return validator.Validate(context.Background(), "1234", key, sealed(t, replyOTP))
}

// replyServer answers each request with a reply that echoes its nonce and
// OTP and is signed with replyRawKey; check, alter and alterSigned are as for
// validateAgainst.
func replyServer(t *testing.T, check func(*http.Request), alter, alterSigned func(url.Values)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check(r)
		}
		reply := url.Values{}
		reply.Set("status", "OK")
		reply.Set("nonce", r.URL.Query().Get("nonce"))
		reply.Set("otp", r.URL.Query().Get("otp"))
		if alter != nil {
			alter(reply)
		}
		reply.Set("h", referenceSignature(reply, []byte(replyRawKey)))
		if alterSigned != nil {
			alterSigned(reply)
		}

		var body strings.Builder
		for name := range reply {
			body.WriteString(name + "=" + reply.Get(name) + "\r\n")
		}
		if _, err := w.Write([]byte(body.String())); err != nil {
			t.Errorf("write response: %v", err)
		}
	}))
}

// TestValidateReplyChecks fails one check of the reply at a time. Every other
// part of the reply is valid, so each error comes from its own check.
func TestValidateReplyChecks(t *testing.T) {
	skipUnderFIPSActivation(t)
	set := func(name, value string) func(url.Values) {
		return func(reply url.Values) { reply.Set(name, value) }
	}
	otherSignature := base64.StdEncoding.EncodeToString(make([]byte, 20))

	cases := []struct {
		name        string
		alter       func(url.Values)
		alterSigned func(url.Values)
		matches     []error // the sentinels the error must match; it must match no other
	}{
		{name: "valid"},
		{name: "status is not OK", alter: set("status", "REPLAYED_OTP"), matches: []error{ErrInvalidOTP}},
		{name: "wrong nonce", alter: set("nonce", "another"), matches: []error{ErrResponseNonceMismatch}},
		{name: "wrong OTP", alter: set("otp", "another"), matches: []error{ErrResponseOTPMismatch}},
		// A missing signature is also an invalid one.
		{name: "missing signature", alterSigned: func(reply url.Values) { reply.Del("h") }, matches: []error{ErrResponseSignatureMissing, ErrResponseSignatureInvalid}},
		{name: "empty signature", alterSigned: set("h", ""), matches: []error{ErrResponseSignatureMissing, ErrResponseSignatureInvalid}},
		{name: "bad signature", alterSigned: set("h", otherSignature), matches: []error{ErrResponseSignatureInvalid}},
	}
	sentinels := []error{
		ErrInvalidOTP, ErrResponseNonceMismatch, ErrResponseOTPMismatch,
		ErrResponseSignatureMissing, ErrResponseSignatureInvalid,
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateAgainst(t, "", nil, tc.alter, tc.alterSigned)
			if tc.matches == nil {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			for _, sentinel := range sentinels {
				want := slices.Contains(tc.matches, sentinel)
				if got := errors.Is(err, sentinel); got != want {
					t.Errorf("errors.Is(%v, %v) = %v, want %v", err, sentinel, got, want)
				}
			}
		})
	}
}

// TestValidateEndpointWithQuery checks that the endpoint's own parameters are
// kept and signed, and cannot replace a parameter of the protocol.
func TestValidateEndpointWithQuery(t *testing.T) {
	skipUnderFIPSActivation(t)
	for _, suffix := range []string{
		"/verify",
		"/verify?",
		"/verify?x=1",
		"/verify?x=1&id=9&h=stale",
		"/verify?x=1&id=9&id=8&otp=o1&otp=o2&nonce=a&nonce=b&timestamp=t1&timestamp=t2&h=h1&h=h2",
	} {
		t.Run(suffix, func(t *testing.T) {
			endpoint, err := url.Parse(suffix)
			if err != nil {
				t.Fatalf("suffix: %v", err)
			}
			configured := endpoint.Query()
			var mu sync.Mutex
			var nonces []string
			check := func(r *http.Request) {
				if r.URL.Path != "/verify" {
					t.Errorf("path = %q, want /verify", r.URL.Path)
				}
				query, err := url.ParseQuery(r.URL.RawQuery)
				if err != nil {
					t.Errorf("query: %v", err)
				}
				// Each key the client sets arrives once, with the client's
				// own value and none the endpoint configured.
				want := map[string]string{
					"id":        "1234",
					"otp":       replyOTP,
					"timestamp": "1",
					"h":         referenceSignature(query, []byte(replyRawKey)),
				}
				if strings.Contains(suffix, "x=1") {
					want["x"] = "1"
				}
				for name, value := range want {
					if got := query[name]; len(got) != 1 || got[0] != value {
						t.Errorf("%s = %q, want one value %q", name, got, value)
					}
				}
				nonce := query["nonce"]
				if len(nonce) != 1 || nonce[0] == "" {
					t.Errorf("nonce = %q, want one non-empty value", nonce)
					return
				}
				for _, value := range configured["nonce"] {
					if nonce[0] == value {
						t.Errorf("nonce = %q, the value the endpoint configured", nonce[0])
					}
				}
				mu.Lock()
				nonces = append(nonces, nonce[0])
				mu.Unlock()
			}

			server := replyServer(t, check, nil, nil)
			defer server.Close()
			key := sealed(t, base64.StdEncoding.EncodeToString([]byte(replyRawKey)))
			validator := NewHTTPValidator(server.Client(), server.URL+suffix)
			for range 2 {
				if err := validator.Validate(context.Background(), "1234", key, sealed(t, replyOTP)); err != nil {
					t.Fatalf("Validate: %v", err)
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if len(nonces) != 2 || nonces[0] == nonces[1] {
				t.Errorf("nonces = %q, want two different values", nonces)
			}
		})
	}
}

func TestValidateRejectsMalformedEndpoint(t *testing.T) {
	skipUnderFIPSActivation(t)
	for _, endpoint := range []string{"https://host/%zz", "https://host/verify?x=%zz"} {
		err := NewHTTPValidator(nil, endpoint).Validate(context.Background(), "1234", sealed(t, "a2V5"), sealed(t, replyOTP))
		if err == nil {
			t.Fatalf("endpoint %q was accepted", endpoint)
		}
		if strings.Contains(err.Error(), replyOTP) {
			t.Errorf("endpoint %q: the error contains the OTP", endpoint)
		}
		if !errors.Is(err, ErrInvalidEndpoint) {
			t.Errorf("endpoint %q: err = %v, want ErrInvalidEndpoint", endpoint, err)
		}
	}
}

func TestValidateRejectsRepeatedEndpointKey(t *testing.T) {
	skipUnderFIPSActivation(t)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()

	key := sealed(t, base64.StdEncoding.EncodeToString([]byte(replyRawKey)))
	err := NewHTTPValidator(server.Client(), server.URL+"/verify?x=1&x=2").Validate(context.Background(), "1234", key, sealed(t, replyOTP))
	if !errors.Is(err, ErrInvalidEndpoint) {
		t.Fatalf("err = %v, want ErrInvalidEndpoint", err)
	}
	if errors.Is(err, ErrInvalidOTP) {
		t.Errorf("err = %v matches ErrInvalidOTP", err)
	}
	if !strings.Contains(err.Error(), `"x"`) {
		t.Errorf("err = %v, want the repeated key named", err)
	}
	if strings.ContainsAny(err.Error(), "12") || strings.Contains(err.Error(), replyOTP) {
		t.Errorf("err = %v carries a query value or the OTP", err)
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("server received %d requests, want none", n)
	}
}
