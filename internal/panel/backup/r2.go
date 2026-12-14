package backup

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// r2Endpoint is var for tests.
var r2Endpoint = func(account string) string { return "https://" + account + ".r2.cloudflarestorage.com" }

// put uploads body (size bytes, SHA-256 hex sum) as bucket/key through R2's S3 API.
// ponytail: one PutObject, so objects are capped at R2's 5 GiB single-upload limit; dumps
// are tens of MB. Multipart upload if a dump ever nears that.
func put(ctx context.Context, client *http.Client, c conf, key string, body io.Reader, size int64, sum string) error {
	// Bucket and key are ours and URL-safe ([a-z0-9-], [A-Za-z0-9/._-]): no escaping.
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, r2Endpoint(c.R2AccountID)+"/"+c.R2Bucket+"/"+key, body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Amz-Content-Sha256", sum)
	sign(req, c.R2AccessKeyID, c.R2SecretAccessKey, "auto", time.Now())
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err // the URL adds nothing and the message stays short
		}
		return err
	}
	defer resp.Body.Close()
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode/100 == 2 {
		return nil
	}
	var e struct{ Code, Message string }
	if xml.Unmarshal(msg, &e) == nil && e.Code != "" {
		return fmt.Errorf("R2: HTTP %d %s: %s", resp.StatusCode, e.Code, e.Message)
	}
	return fmt.Errorf("R2: HTTP %d", resp.StatusCode)
}

// sign adds AWS Signature Version 4 headers for service s3, covering Host and every
// header already set on req. The X-Amz-Content-Sha256 header must hold the payload hash.
func sign(req *http.Request, keyID, secret, region string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	day := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)

	names := []string{"host"}
	vals := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		names = append(names, lk)
		vals[lk] = strings.TrimSpace(strings.Join(v, ","))
	}
	slices.Sort(names)
	var canon strings.Builder
	for _, n := range names {
		canon.WriteString(n + ":" + vals[n] + "\n")
	}
	signed := strings.Join(names, ";")
	creq := strings.Join([]string{req.Method, req.URL.EscapedPath(), req.URL.RawQuery, canon.String(), signed, req.Header.Get("X-Amz-Content-Sha256")}, "\n")

	scope := day + "/" + region + "/s3/aws4_request"
	h := sha256.Sum256([]byte(creq))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(h[:])
	k := mac([]byte("AWS4"+secret), day)
	for _, part := range []string{region, "s3", "aws4_request"} {
		k = mac(k, part)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keyID+"/"+scope+", SignedHeaders="+signed+", Signature="+hex.EncodeToString(mac(k, toSign)))
}

func mac(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
