package oauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-auth/pkg/internal/credential"
)

// heldMembers replaces memberBuffer for the test and returns every buffer it
// hands out, over its full capacity, so that the test holds on to the backing
// array of each value a rawMember stored, an earlier one included.
func heldMembers(t *testing.T) *[][]byte {
	t.Helper()
	var held [][]byte
	saved := memberBuffer
	memberBuffer = func(n int) []byte {
		buf := make([]byte, n)
		held = append(held, buf[:cap(buf)])
		return buf
	}
	t.Cleanup(func() { memberBuffer = saved })
	return &held
}

// unwipedMembers names each held buffer that is not all zero.
func unwipedMembers(held [][]byte) []string {
	var dirty []string
	for i, buf := range held {
		if bytes.Count(buf, []byte{0}) != len(buf) {
			dirty = append(dirty, strconv.Itoa(i)+": "+strconv.Quote(string(buf)))
		}
	}
	return dirty
}

// heldValue reports whether a buffer of n bytes was handed out, the earlier
// value's among them: without it, no unwiped buffer could show.
func heldValue(held [][]byte, n int) bool {
	for _, buf := range held {
		if len(buf) == n {
			return true
		}
	}
	return false
}

// repeats are the lengths of a second value against the first: shorter,
// equal and longer. first is a value with len(second)+longerBy bytes.
var repeats = map[string]int{
	"shorter second value": 6,
	"equal second value":   0,
	"longer second value":  -6,
}

// otherCase writes key in another case, which encoding/json matches too.
func otherCase(key string) string {
	return strings.ToUpper(key[:1]) + key[1:]
}

// TestRawMember_RepeatedMember covers the type: a second value, shorter, equal
// or longer, under the same key or one in another case, wipes the earlier
// value's backing array and is the one stored.
func TestRawMember_RepeatedMember(t *testing.T) {
	const second = `"second-value"`
	for name, longerBy := range repeats {
		first := `"` + strings.Repeat("s", len(second)-2+longerBy) + `"`
		t.Run(name+"/UnmarshalJSON", func(t *testing.T) {
			var m rawMember
			if err := m.UnmarshalJSON([]byte(first)); err != nil {
				t.Fatal(err)
			}
			earlier := m[:cap(m)]
			if err := m.UnmarshalJSON([]byte(second)); err != nil {
				t.Fatal(err)
			}
			if dirty := unwipedMembers([][]byte{earlier}); dirty != nil {
				t.Errorf("earlier value left unwiped: %v", dirty)
			}
			if string(m) != second {
				t.Errorf("member = %s, want %s", m, second)
			}
			kept := m[:cap(m)]
			m.wipe()
			if dirty := unwipedMembers([][]byte{kept}); m != nil || dirty != nil {
				t.Errorf("after wipe: member %q, unwiped %v", m, dirty)
			}
		})
		for _, key := range []string{"member", otherCase("member")} {
			t.Run(name+"/json.Unmarshal/"+key, func(t *testing.T) {
				held := heldMembers(t)
				var reply struct {
					Member rawMember `json:"member"`
				}
				body := `{"member":` + first + `,"` + key + `":` + second + `}`
				if err := json.Unmarshal([]byte(body), &reply); err != nil {
					t.Fatal(err)
				}
				if string(reply.Member) != second {
					t.Errorf("member = %s, want the last, %s", reply.Member, second)
				}
				if len(*held) != 2 {
					t.Fatalf("%d buffers handed out, want 2", len(*held))
				}
				if dirty := unwipedMembers((*held)[:1]); dirty != nil {
					t.Errorf("earlier value left unwiped: %v", dirty)
				}
				reply.Member.wipe()
				if dirty := unwipedMembers(*held); dirty != nil {
					t.Errorf("after wipe, unwiped: %v", dirty)
				}
			})
		}
	}
}

// TestReplyErrorMember_RepeatedMember covers the error member read through
// errorInReply, errorInBody for a cut reply and replyStatus: with an earlier
// error member that holds a secret, the last member's code counts and no
// buffer of either value is left unwiped.
func TestReplyErrorMember_RepeatedMember(t *testing.T) {
	const code = "invalid_grant"
	read := map[string]func(body []byte) string{
		"errorInReply": func(body []byte) string {
			return errorInReply(ErrTokenExchangeFailed, http.StatusBadRequest, body).Error()
		},
		"errorInBody cut": func(body []byte) string {
			return errorInBody(ErrTokenExchangeFailed, http.StatusBadRequest, body[:len(body)-1], true).Error()
		},
		"replyStatus": func(body []byte) string { return replyStatus(http.StatusBadRequest, body, false) },
	}
	for name, longerBy := range repeats {
		secret := strings.Repeat("s", len(code)+longerBy)
		for _, key := range []string{"error", otherCase("error"), "ERROR"} {
			for readName, readBody := range read {
				t.Run(name+"/"+key+"/"+readName, func(t *testing.T) {
					held := heldMembers(t)
					body := []byte(`{"error":"` + secret + `","` + key + `":"` + code + `","x":1}`)
					text := readBody(body)
					if readName != "errorInBody cut" && (len(*held) < 2 || !heldValue(*held, len(secret)+2)) {
						t.Errorf("the earlier value was not held: %d buffers", len(*held))
					}
					if !strings.Contains(text, "status 400: "+code) || strings.Contains(text, secret) {
						t.Errorf("error = %q, want the last code %q and not the earlier value", text, code)
					}
					if dirty := unwipedMembers(*held); dirty != nil {
						t.Errorf("unwiped: %v", dirty)
					}
				})
			}
			t.Run(name+"/"+key+"/replyErrorMember", func(t *testing.T) {
				held := heldMembers(t)
				body := []byte(`{"error":"` + secret + `","` + key + `":"` + code + `"}`)
				m := replyErrorMember(body, false)
				if string(m) != `"`+code+`"` {
					t.Errorf("member = %s, want the last, %q", m, code)
				}
				if dirty := unwipedMembers(append(*held, m[len(m):cap(m)])); len(dirty) > 1 || len(dirty) == 1 && !strings.Contains(dirty[0], code) {
					t.Errorf("before the caller's wipe, unwiped beyond the member: %v", dirty)
				}
				m.wipe()
				if dirty := unwipedMembers(*held); len(*held) < 2 || dirty != nil {
					t.Errorf("%d buffers held, unwiped: %v", len(*held), dirty)
				}
			})
		}
	}
}

// TestParseTokenResponse_RepeatedMember covers each token member of a token
// reply: a repeated member, under the same key or one in another case, gives
// the last value and leaves no buffer of either value unwiped, also when the
// reply is then refused, by a member of the wrong type or by a last value that
// is not a string.
func TestParseTokenResponse_RepeatedMember(t *testing.T) {
	const second = "second-token-value"
	members := map[string]func(*Token) enclave.ByteAccess{
		"access_token":  func(token *Token) enclave.ByteAccess { return token.accessToken },
		"refresh_token": func(token *Token) enclave.ByteAccess { return token.refreshToken },
		"id_token":      func(token *Token) enclave.ByteAccess { return token.idToken },
	}
	endings := map[string]string{
		"accepted":            "",
		"refused by its type": `,"expires_in":"soon"`,
	}
	for member := range members {
		for name, longerBy := range repeats {
			first := strings.Repeat("s", len(second)+longerBy)
			for _, key := range []string{member, otherCase(member), strings.ToUpper(member)} {
				for endingName, ending := range endings {
					t.Run(member+"/"+name+"/"+key+"/"+endingName, func(t *testing.T) {
						held := heldMembers(t)
						base := `"token_type":"Bearer"`
						if member != "access_token" {
							base += `,"access_token":"access"`
						}
						body := `{"` + member + `":"` + first + `",` + base + `,"` + key + `":"` + second + `"` + ending + `}`
						token, err := parseTokenResponse([]byte(body))
						if len(*held) < 2 || !heldValue(*held, len(first)+2) {
							t.Errorf("the earlier value was not held: %d buffers", len(*held))
						}
						if ending == "" {
							if err != nil {
								t.Fatalf("parseTokenResponse() failed: %v", err)
							}
							defer token.Destroy()
							var got string
							if err := credential.WithBytes(members[member](token), func(b []byte) error {
								got = string(b)
								return nil
							}); err != nil {
								t.Fatal(err)
							}
							if got != second {
								t.Errorf("%s = %q, want the last value %q", member, got, second)
							}
						} else if !errors.Is(err, ErrTokenExchangeFailed) {
							t.Fatalf("error = %v, want %v", err, ErrTokenExchangeFailed)
						}
						if dirty := unwipedMembers(*held); dirty != nil {
							t.Errorf("unwiped: %v", dirty)
						}
					})
				}
			}
			t.Run(member+"/"+name+"/last value not a string", func(t *testing.T) {
				held := heldMembers(t)
				body := `{"access_token":"access","token_type":"Bearer","` + member + `":"` + first + `","` + otherCase(member) + `":42}`
				if _, err := parseTokenResponse([]byte(body)); !errors.Is(err, ErrTokenExchangeFailed) {
					t.Fatalf("error = %v, want %v", err, ErrTokenExchangeFailed)
				}
				if len(*held) < 2 || !heldValue(*held, len(first)+2) {
					t.Errorf("the earlier value was not held: %d buffers", len(*held))
				}
				if dirty := unwipedMembers(*held); dirty != nil {
					t.Errorf("unwiped: %v", dirty)
				}
			})
		}
	}
}
