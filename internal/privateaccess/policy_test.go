package privateaccess

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func privatePolicyFixture(t *testing.T) Policy {
	return Policy{Purpose: PrivatePurpose, InstanceID: "private_i", DeviceID: "device", ClientID: "client", GrantID: "g1", Epoch: 1, ProviderCredential: configSecret(t, "provider"), VisitorCredential: configSecret(t, "visitor"), GrantSecret: configSecret(t, "grant"), ExpiresAt: time.Now().Add(time.Minute)}
}
func policyUser(p Policy, role string) map[string]any {
	user, credential := ProviderUser(p.DeviceID), p.ProviderCredential.Value
	if role == "visitor" {
		user = VisitorUser(p.ClientID)
		credential = p.VisitorCredential.Value
	}
	return map[string]any{"user": user, "run_id": "observed-control", "metas": map[string]string{"purpose": PrivatePurpose, "instance_id": p.InstanceID, "device_id": p.DeviceID, "client_id": p.ClientID, "grant_id": p.GrantID, "epoch": "1", "role": role, "credential": credential}}
}
func policyProxy(p Policy) map[string]any {
	return map[string]any{"user": policyUser(p, "provider"), "proxy_name": ProviderUser(p.DeviceID) + "." + GrantProxyName(p.GrantID), "proxy_type": "stcp", "sk": p.GrantSecret.Value, "allow_users": []string{VisitorUser(p.ClientID)}}
}
func authorizeMap(p Policy, op string, c map[string]any) PolicyDecision {
	b, _ := json.Marshal(c)
	return p.Authorize(op, b)
}
func TestPrivateLoginIsPreNativeAuth(t *testing.T) {
	p := privatePolicyFixture(t)
	for _, role := range []string{"provider", "visitor"} {
		c := policyUser(p, role)
		c["run_id"] = ""
		d := authorizeMap(p, "Login", c)
		if !d.Allowed || !d.CredentialChecked || d.ControlObserved {
			t.Fatal("Login misclassified", d)
		}
		c["run_id"] = "client-supplied"
		if authorizeMap(p, "Login", c).ControlObserved {
			t.Fatal("Login RunID treated as ACK")
		}
	}
	for _, key := range []string{"purpose", "instance_id", "device_id", "client_id", "grant_id", "epoch", "role", "credential"} {
		for _, value := range []string{"", "wrong"} {
			c := policyUser(p, "provider")
			c["metas"].(map[string]string)[key] = value
			if authorizeMap(p, "Login", c).Allowed {
				t.Fatal("invalid metadata accepted", key)
			}
		}
	}
}
func TestPrivateNewProxyExactPolicy(t *testing.T) {
	p := privatePolicyFixture(t)
	good := authorizeMap(p, "NewProxy", policyProxy(p))
	if !good.Allowed || !good.ControlObserved || good.CredentialChecked {
		t.Fatal(good)
	}
	cases := map[string]func(map[string]any){
		"visitor": func(c map[string]any) { c["user"] = policyUser(p, "visitor") },
		"string_user": func(c map[string]any) {
			c["user"] = ProviderUser(p.DeviceID)
			c["metas"] = policyUser(p, "provider")["metas"]
		},
		"top_metadata": func(c map[string]any) {
			c["metas"] = policyUser(p, "provider")["metas"]
			delete(c["user"].(map[string]any), "metas")
		},
		"wrong_nested_top_valid": func(c map[string]any) {
			c["metas"] = policyUser(p, "provider")["metas"]
			c["user"].(map[string]any)["metas"].(map[string]string)["credential"] = "wrong"
		},
		"run_id_empty":  func(c map[string]any) { c["user"].(map[string]any)["run_id"] = "" },
		"run_id_top":    func(c map[string]any) { c["run_id"] = "top"; delete(c["user"].(map[string]any), "run_id") },
		"wildcard":      func(c map[string]any) { c["allow_users"] = []string{"*"} },
		"empty_user":    func(c map[string]any) { c["allow_users"] = []string{""} },
		"extra_user":    func(c map[string]any) { c["allow_users"] = []string{VisitorUser(p.ClientID), "other"} },
		"missing_allow": func(c map[string]any) { delete(c, "allow_users") },
		"short_name":    func(c map[string]any) { c["proxy_name"] = GrantProxyName(p.GrantID) },
		"other_grant":   func(c map[string]any) { c["proxy_name"] = ProviderUser(p.DeviceID) + ".grant_other_s" },
		"public_tcp":    func(c map[string]any) { c["proxy_type"] = "tcp" },
		"xtcp":          func(c map[string]any) { c["proxy_type"] = "xtcp" },
		"remote_port":   func(c map[string]any) { c["remote_port"] = 37009 },
		"secret":        func(c map[string]any) { c["sk"] = "tampered" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			c := policyProxy(p)
			mutate(c)
			d := authorizeMap(p, "NewProxy", c)
			if d.Allowed || d.ControlObserved {
				t.Fatal(d)
			}
		})
	}
	for _, key := range []string{"purpose", "instance_id", "device_id", "client_id", "grant_id", "epoch", "role", "credential"} {
		for _, missing := range []bool{false, true} {
			c := policyProxy(p)
			m := c["user"].(map[string]any)["metas"].(map[string]string)
			if missing {
				delete(m, key)
			} else {
				m[key] = "wrong"
			}
			if authorizeMap(p, "NewProxy", c).Allowed {
				t.Fatal("invalid nested metadata accepted", key)
			}
		}
	}
	// Top-level proxy metas never override valid nested identity either.
	c := policyProxy(p)
	c["metas"] = map[string]string{"credential": "wrong", "role": "visitor"}
	if !authorizeMap(p, "NewProxy", c).Allowed {
		t.Fatal("top-level proxy metadata used as identity")
	}
}
func TestPrivateCallbackOutputRedaction(t *testing.T) {
	p := privatePolicyFixture(t)
	// Construct actual wire payloads from maps: decode-only DTO MarshalJSON
	// deliberately cannot be used to produce requests.
	for _, op := range []string{"Login", "NewProxy"} {
		t.Run(op, func(t *testing.T) {
			wire := policyProxy(p)
			if op == "Login" {
				wire = policyUser(p, "provider")
			}
			wire["sk"] = p.GrantSecret.Value
			payload, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(payload), p.ProviderCredential.Value) || !strings.Contains(string(payload), p.GrantSecret.Value) {
				t.Fatal("fixture lacks wire secrets")
			}
			var c privatePluginContent
			if err := json.Unmarshal(payload, &c); err != nil {
				t.Fatal(err)
			}
			// Authorize decodes sk separately. Populate it to check every DTO field.
			c.SecretKey = p.GrantSecret.Value
			var u privateUserInfo
			if op == "Login" {
				if err := json.Unmarshal(c.User, &u.User); err != nil {
					t.Fatal(err)
				}
				u.Metas, u.RunID = c.Metas, c.RunID
			} else if err := json.Unmarshal(c.User, &u); err != nil {
				t.Fatal(err)
			}
			if u.Metas["credential"] != p.ProviderCredential.Value {
				t.Fatal("decode lost credential")
			}
			if !p.Authorize(op, payload).Allowed {
				t.Fatal("wire authorization changed")
			}
			for _, value := range []any{c, &c, u, &u} {
				encoded, err := json.Marshal(value)
				if err != nil {
					t.Fatal(err)
				}
				if string(encoded) != `{"redacted":true}` {
					t.Fatal("callback JSON must discard all fields")
				}
				for _, output := range []string{string(encoded), fmt.Sprint(value), fmt.Sprintf("%+v", value), fmt.Sprintf("%#v", value)} {
					for _, secret := range []string{p.ProviderCredential.Value, p.GrantSecret.Value} {
						if strings.Contains(output, secret) {
							t.Fatal("callback output leaked secret")
						}
					}
				}
			}
		})
	}
}

func TestPrivateOperationBoundaries(t *testing.T) {
	p := privatePolicyFixture(t)
	for _, op := range []string{"NewVisitor", "NewVisitorConn", "Unknown", ""} {
		if authorizeMap(p, op, policyProxy(p)).Allowed {
			t.Fatal("unknown op accepted")
		}
	}
	for _, op := range []string{"NewUserConn", "CloseProxy", "NewWorkConn", "Ping"} {
		c := policyProxy(p)
		if !authorizeMap(p, op, c).Allowed {
			t.Fatal("provider callback rejected", op)
		}
		c["user"] = policyUser(p, "visitor")
		if authorizeMap(p, op, c).Allowed != (op == "Ping") {
			t.Fatal("visitor role boundary", op)
		}
	}
	for _, mutate := range []func(*Policy){func(p *Policy) { p.Revoked = true }, func(p *Policy) { p.ExpiresAt = time.Now().Add(-time.Second) }, func(p *Policy) { p.Epoch = 2 }, func(p *Policy) { p.InstanceID = "other" }, func(p *Policy) { p.GrantSecret = p.ProviderCredential }} {
		bad := p
		mutate(&bad)
		if authorizeMap(bad, "NewProxy", policyProxy(p)).Allowed {
			t.Fatal("stale/mismatched policy accepted")
		}
	}
	for _, raw := range []string{"null", "{}", "[]", "{", "{\"user\":null}"} {
		if p.Authorize("Login", json.RawMessage(raw)).Allowed {
			t.Fatal("malformed payload accepted")
		}
	}
	b, _ := json.Marshal(p)
	for _, secret := range []string{p.ProviderCredential.Value, p.VisitorCredential.Value, p.GrantSecret.Value} {
		if strings.Contains(string(b), secret) || strings.Contains(fmt.Sprintf("%#v", p), secret) {
			t.Fatal("policy leaked secret")
		}
	}
}
