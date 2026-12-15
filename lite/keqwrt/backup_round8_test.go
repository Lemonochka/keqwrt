package keqwrt

import "testing"

func TestRound8BackupTargets(t *testing.T) {
	// Distinct WS hosts have the same legacy node ID. The third item
	// is a different display name for the second physical connection.
	raw := []byte(`{"format":"keqdis_backup","data":{
		"servers":{"activeServerId":"alias","items":[
			{"id":"a","config":"vless://00000000-0000-4000-8000-000000000001@edge.example:443?type=ws&host=a.example#Edge"},
			{"id":"b","config":"vless://00000000-0000-4000-8000-000000000001@edge.example:443?type=ws&host=b.example#Edge"},
			{"id":"alias","config":"vless://00000000-0000-4000-8000-000000000001@edge.example:443?type=ws&host=b.example#Alias"}
		]},
		"routes":[
			{"content":"sites","sites":"one.example","target":"server","server":"b"},
			{"content":"sites","sites":"two.example","target":"server","server":"alias"}
		]
	}}`)
	for _, mode := range []string{"merge", "replace"} {
		t.Run(mode, func(t *testing.T) {
			st := DefaultState()
			if _, err := ApplyBackupImport(st, raw, mode, "", ""); err != nil {
				t.Fatal(err)
			}
			if len(st.AllServers()) != 2 {
				t.Fatal("duplicate connection was not folded")
			}
			if n := st.ActiveServer(); n == nil || n.WSHost != "b.example" {
				t.Error("active selection not bound to retained server")
			}
			checked := 0
			for _, r := range st.Routes {
				if r.Target == "one.example" || r.Target == "two.example" {
					checked++
					if n := st.FindServer(r.ServerID); r.Out != "server" || n == nil || n.WSHost != "b.example" {
						t.Errorf("%s bound to wrong or missing server", r.Target)
					}
				}
			}
			if checked != 2 {
				t.Fatalf("checked %d routes, want 2", checked)
			}
		})
	}
}

func TestRound8BackupAutoSelection(t *testing.T) {
	st := DefaultState()
	st.Subs = append([]Subscription{{ID: "local", URL: "https://sub.example/list"}}, st.Subs...)
	raw := []byte(`{"format":"keqdis_backup","data":{
		"subscriptions":[{"id":"remote","url":"https://sub.example/list","autoSelect":true}],
		"servers":{"items":[{"id":"a","type":"subscription","subscriptionId":"remote",
			"config":"vless://00000000-0000-4000-8000-000000000001@edge.example:443#Edge"}]}
	}}`)
	if _, err := ApplyBackupImport(st, raw, "merge", "", ""); err != nil {
		t.Fatal(err)
	}
	if !st.Auto || st.AutoSubID != "local" {
		t.Fatalf("auto-selection lost on URL match: %q", st.AutoSubID)
	}
}

func TestRound8BackupSubIDCollision(t *testing.T) {
	st := DefaultState()
	st.Subs = append([]Subscription{{ID: "one", URL: "https://sub.example/local"}}, st.Subs...)
	raw := []byte(`{"subs":[{"id":"one","url":"https://sub.example/other"}]}`)
	if _, err := ApplyBackupImport(st, raw, "merge", "", ""); err != nil {
		t.Fatal(err)
	}
	if len(st.Subs) != 3 || st.Subs[0].ID != "one" || st.Subs[1].ID == "one" || st.Subs[1].ID == "" {
		t.Fatal("two distinct subscriptions share an ID")
	}
}
