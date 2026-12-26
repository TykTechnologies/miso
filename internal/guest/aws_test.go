package guest

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/probelabs/miso/internal/deployment"
)

func TestGuestProxy(t *testing.T) {
	c := Config{ListenIP: deployment.PrimaryNetwork + ".138"}
	const valid = "http://" + deployment.PrimaryNetwork + ".52:3128"
	for _, v := range []string{"", valid} {
		u, err := guestProxy(c, v)
		if err != nil || (u == nil) != (v == "") || u != nil && u.String() != v {
			t.Fatal(u, err)
		}
	}
	for _, v := range []string{"http://localhost:3128", "http://" + deployment.PrimaryNetwork + ".51:3128", valid + "@example.invalid"} {
		if _, err := guestProxy(c, v); err == nil {
			t.Fatal(v)
		}
	}
}

func TestSingleHibernateRequest(t *testing.T) {
	for _, tc := range []struct {
		code   string
		status int
		want   outcome
	}{
		{"", 200, accepted}, {"UnauthorizedOperation", 403, rejected}, {"InvalidParameterValue", 400, rejected}, {"RequestTimeout", 400, ambiguous}, {"InternalError", 500, ambiguous}, {"ServiceUnavailable", 503, ambiguous},
	} {
		t.Run(fmt.Sprint(tc.status, tc.code), func(t *testing.T) {
			var requests atomic.Int32
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != "POST" || r.PostFormValue("Action") != "StopInstances" || r.PostFormValue("Hibernate") != "true" || r.PostFormValue("InstanceId.1") != "i-test" || r.PostFormValue("InstanceId.2") != "" || r.PostFormValue("Force") != "" {
					t.Error(r.PostForm)
				}
				w.Header().Set("Content-Type", "text/xml")
				w.WriteHeader(tc.status)
				if tc.status == 200 {
					fmt.Fprint(w, "<StopInstancesResponse/>")
					return
				}
				fmt.Fprintf(w, "<Response><Errors><Error><Code>%s</Code><Message>test</Message></Error></Errors></Response>", tc.code)
			}))
			defer s.Close()
			cfg := aws.Config{Region: deployment.Region, BaseEndpoint: aws.String(s.URL), Credentials: aws.AnonymousCredentials{}, HTTPClient: s.Client()}
			if got := hibernate(t.Context(), cfg, "i-test"); got != tc.want || requests.Load() != 1 {
				t.Fatalf("got %v after %d requests", got, requests.Load())
			}
		})
	}
}
