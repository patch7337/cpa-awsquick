package attachment

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/gif"
	"image/png"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"golang.org/x/image/webp"
)

const (
	uploadAttachmentPath  = "/integration/quick-work/upload-attachment"
	dlpStatusPath         = "/integration/quick-work/attachment-dlp-status"
	defaultPollInterval   = 1500 * time.Millisecond
	defaultMaxPollAttempt = 60
	defaultDLPMaxDuration = 45 * time.Second
)

// AttachmentRef matches Quick 1.2.4759 user_message.payload.attachments items
// while preserving clean internal Go field accessors.
type AttachmentRef struct {
	ID                  string `json:"id,omitempty"`
	Type                string `json:"type"`
	AttachmentID        string `json:"attachmentId"`
	Filename            string `json:"name"`
	ContentType         string `json:"mimeType"`
	SizeBytes           int64  `json:"size"`
	ContentSha256       string `json:"contentSha256,omitempty"`
	Path                string `json:"path,omitempty"`
	DataPlaneServerPath string `json:"-"`
	BoundOutOfBand      bool   `json:"boundOutOfBand,omitempty"`
}

// Uploader uploads attachments via Quick's direct AIDP DataPlane endpoints
// (/integration/quick-work/upload-attachment + /attachment-dlp-status),
// automatically falling back to the legacy 3-step qbs-event S3 presigned flow
// when upload-attachment returns 404/405.
type Uploader struct {
	PollInterval    time.Duration
	MaxPollAttempts int
}

func NewUploader() *Uploader {
	return &Uploader{
		PollInterval:    defaultPollInterval,
		MaxPollAttempts: defaultMaxPollAttempt,
	}
}

type InitResult struct {
	AttachmentID  string
	UploadURL     string
	UploadHeaders map[string]string
}

var awsQuickUploadAllowedMIMEs = map[string]struct{}{
	"application/zip": {},
	"video/x-ms-wmv":  {},
	"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {},
	"text/rtf":                      {},
	"text/csv":                      {},
	"text/x-python-script":          {},
	"video/x-m4v":                   {},
	"video/quicktime":               {},
	"application/yaml":              {},
	"application/vnd.ms-outlook":    {},
	"application/json":              {},
	"text/plain":                    {},
	"audio/x-m4a":                   {},
	"video/x-msvideo":               {},
	"application/x-twbx":            {},
	"video/webm":                    {},
	"text/html":                     {},
	"text/x-java-source":            {},
	"text/javascript":               {},
	"application/msword":            {},
	"application/x-pbit":            {},
	"text/xslt+xml":                 {},
	"application/vnd.ms-excel":      {},
	"application/vnd.ms-powerpoint": {},
	"text/markdown":                 {},
	"application/pdf":               {},
	"application/vnd.openxmlformats-officedocument.wordprocessingml.document": {},
	"text/vtt":           {},
	"application/x-pbix": {},
	"video/x-matroska":   {},
	"image/png":          {},
	"text/xml":           {},
	"application/vnd.openxmlformats-officedocument.presentationml.template":     {},
	"application/vnd.openxmlformats-officedocument.presentationml.presentation": {},
	"application/vnd.openxmlformats-officedocument.spreadsheetml.template":      {},
	"audio/mp4":          {},
	"video/mpeg":         {},
	"application/x-yaml": {},
	"image/jpeg":         {},
	"video/mp4":          {},
	"audio/mpeg":         {},
}

var awsQuickUploadMIMEAliases = map[string]string{
	"image/jpg":                "image/jpeg",
	"application/javascript":   "text/javascript",
	"application/x-javascript": "text/javascript",
	"application/xml":          "text/xml",
	"text/yaml":                "application/yaml",
	"text/x-yaml":              "application/yaml",
	"text/x-python":            "text/x-python-script",
	"text/x-java":              "text/x-java-source",
	"application/rtf":          "text/rtf",
	"application/typescript":   "text/plain",
	"application/x-typescript": "text/plain",
	"application/x-sh":         "text/plain",
	"application/x-httpd-php":  "text/plain",
	"application/toml":         "text/plain",
	"application/sql":          "text/plain",
	"application/graphql":      "text/plain",
}

var awsQuickExtToMIME = map[string]string{
	"pdf":      "application/pdf",
	"png":      "image/png",
	"jpg":      "image/jpeg",
	"jpeg":     "image/jpeg",
	"json":     "application/json",
	"md":       "text/markdown",
	"markdown": "text/markdown",
	"csv":      "text/csv",
	"xml":      "text/xml",
	"html":     "text/html",
	"htm":      "text/html",
	"yaml":     "application/yaml",
	"yml":      "application/yaml",
	"py":       "text/x-python-script",
	"java":     "text/x-java-source",
	"js":       "text/javascript",
	"mjs":      "text/javascript",
	"cjs":      "text/javascript",
	"rtf":      "text/rtf",
	"vtt":      "text/vtt",
	"zip":      "application/zip",
	"doc":      "application/msword",
	"docx":     "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"xls":      "application/vnd.ms-excel",
	"xlsx":     "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"ppt":      "application/vnd.ms-powerpoint",
	"pptx":     "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	"txt":      "text/plain",
	"ts":       "text/plain",
	"tsx":      "text/plain",
	"jsx":      "text/plain",
	"css":      "text/plain",
	"scss":     "text/plain",
	"less":     "text/plain",
	"go":       "text/plain",
	"rs":       "text/plain",
	"c":        "text/plain",
	"cpp":      "text/plain",
	"h":        "text/plain",
	"hpp":      "text/plain",
	"sh":       "text/plain",
	"bash":     "text/plain",
	"zsh":      "text/plain",
	"sql":      "text/plain",
	"toml":     "text/plain",
	"ini":      "text/plain",
	"cfg":      "text/plain",
	"conf":     "text/plain",
	"log":      "text/plain",
	"env":      "text/plain",
}

// NormalizeUploadContentType normalizes a client-supplied MIME type into AWS Quick's strict
// `/integration/quick-work/upload-attachment` Smithy enum allowlist (matching upstream v0.1.47).
func NormalizeUploadContentType(mimeType, filename string) string {
	base := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	if aliased, ok := awsQuickUploadMIMEAliases[base]; ok {
		base = aliased
	}
	if _, ok := awsQuickUploadAllowedMIMEs[base]; ok {
		return base
	}
	if strings.HasPrefix(base, "text/") {
		return "text/plain"
	}
	fn := strings.TrimSpace(filename)
	if dot := strings.LastIndexByte(fn, '.'); dot > 0 && dot+1 < len(fn) {
		ext := strings.ToLower(strings.TrimSpace(fn[dot+1:]))
		if mapped, ok := awsQuickExtToMIME[ext]; ok {
			if _, allowed := awsQuickUploadAllowedMIMEs[mapped]; allowed {
				return mapped
			}
		}
	}
	return "text/plain"
}

const (
	maxTranscodeImageDimension = 16384
	maxTranscodeImagePixels    = 64_000_000
)

// TranscodeUnsupportedImageToPNG converts Anthropic-supported image/gif and image/webp payloads
// into lossless image/png before AWS Quick's strict Smithy MIME enum allowlist (which only permits
// image/png and image/jpeg) would otherwise downgrade them to text/plain.
func TranscodeUnsupportedImageToPNG(contentType, filename string, data []byte) ([]byte, string, string, bool, error) {
	if len(data) == 0 {
		return data, contentType, filename, false, nil
	}
	base := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	lowerFn := strings.ToLower(strings.TrimSpace(filename))
	isGIF := base == "image/gif" || strings.HasSuffix(lowerFn, ".gif") ||
		(len(data) >= 6 && (string(data[:6]) == "GIF87a" || string(data[:6]) == "GIF89a"))
	isWEBP := base == "image/webp" || strings.HasSuffix(lowerFn, ".webp") ||
		(len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP")
	if !isGIF && !isWEBP {
		return data, contentType, filename, false, nil
	}

	var (
		cfg image.Config
		img image.Image
		err error
	)
	if isGIF {
		cfg, err = gif.DecodeConfig(bytes.NewReader(data))
	} else {
		cfg, err = webp.DecodeConfig(bytes.NewReader(data))
	}
	if err != nil {
		return nil, "", "", false, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("invalid %s image payload: %v", base, err), http.StatusBadRequest)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > maxTranscodeImageDimension || cfg.Height > maxTranscodeImageDimension || int64(cfg.Width)*int64(cfg.Height) > maxTranscodeImagePixels {
		return nil, "", "", false, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("image dimensions %dx%d exceed safe transcode limits", cfg.Width, cfg.Height), http.StatusBadRequest)
	}
	if isGIF {
		img, err = gif.Decode(bytes.NewReader(data))
	} else {
		img, err = webp.Decode(bytes.NewReader(data))
	}
	if err != nil {
		return nil, "", "", false, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("decode %s image failed: %v", base, err), http.StatusBadRequest)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, "", "", false, abi.NewError(abi.ErrorCodePluginError, fmt.Sprintf("encode png failed: %v", err), http.StatusInternalServerError)
	}
	newFilename := strings.TrimSpace(filename)
	switch {
	case strings.HasSuffix(lowerFn, ".webp"):
		newFilename = newFilename[:len(newFilename)-5] + ".png"
	case strings.HasSuffix(lowerFn, ".gif"):
		newFilename = newFilename[:len(newFilename)-4] + ".png"
	case newFilename == "":
		newFilename = "image.png"
	case !strings.HasSuffix(lowerFn, ".png"):
		newFilename += ".png"
	}
	return out.Bytes(), "image/png", newFilename, true, nil
}

func (u *Uploader) Upload(
	ctx context.Context,
	cfg config.Config,
	tenantURL string,
	bearerToken string,
	proxyURL string,
	filename string,
	contentType string,
	data []byte,
) (AttachmentRef, error) {
	// Upload steps are replay-safe (a duplicate attachment registration only leaves an orphan),
	// so allow one retry on a stale pooled keep-alive connection.
	ctx = transport.WithStaleConnRetry(ctx)
	if strings.TrimSpace(filename) == "" {
		filename = "attachment.bin"
	}
	if len(data) == 0 {
		return AttachmentRef{}, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("attachment %q payload is empty", filename), http.StatusBadRequest)
	}
	if converted, nextCT, nextName, changed, tErr := TranscodeUnsupportedImageToPNG(contentType, filename, data); tErr != nil {
		return AttachmentRef{}, tErr
	} else if changed {
		data = converted
		contentType = nextCT
		filename = nextName
	}
	contentType = NormalizeUploadContentType(contentType, filename)
	if strings.TrimSpace(tenantURL) == "" {
		tenantURL = config.DefaultSocialDataPlaneBaseURL
	}

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])
	attType := "file"
	if strings.HasPrefix(strings.ToLower(contentType), "image/") {
		attType = "image"
	}

	attID, srvPath, fallback, err := u.uploadViaDataPlane(ctx, cfg, tenantURL, bearerToken, proxyURL, filename, contentType, data)
	if err == nil {
		if err := u.pollDataPlaneDLP(ctx, cfg, tenantURL, bearerToken, proxyURL, attID); err != nil {
			return AttachmentRef{}, err
		}
		return AttachmentRef{
			ID:                  attID,
			Type:                attType,
			AttachmentID:        attID,
			Filename:            filename,
			ContentType:         contentType,
			SizeBytes:           int64(len(data)),
			ContentSha256:       shaHex,
			Path:                srvPath,
			DataPlaneServerPath: srvPath,
			BoundOutOfBand:      srvPath != "",
		}, nil
	}
	if !fallback {
		return AttachmentRef{}, err
	}

	initRes, err := u.initUpload(ctx, cfg, tenantURL, bearerToken, proxyURL, filename, contentType, int64(len(data)))
	if err != nil {
		return AttachmentRef{}, err
	}

	if err := u.putBinary(ctx, cfg, proxyURL, initRes.UploadURL, initRes.UploadHeaders, data); err != nil {
		return AttachmentRef{}, err
	}

	if err := u.pollDLP(ctx, cfg, tenantURL, bearerToken, proxyURL, initRes.AttachmentID); err != nil {
		return AttachmentRef{}, err
	}

	return AttachmentRef{
		ID:            initRes.AttachmentID,
		Type:          attType,
		AttachmentID:  initRes.AttachmentID,
		Filename:      filename,
		ContentType:   contentType,
		SizeBytes:     int64(len(data)),
		ContentSha256: shaHex,
	}, nil
}

func (u *Uploader) uploadViaDataPlane(
	ctx context.Context,
	cfg config.Config,
	tenantURL, bearerToken, proxyURL, filename, contentType string,
	data []byte,
) (attachmentID string, serverPath string, shouldFallback bool, err error) {
	q := url.Values{}
	q.Set("name", filename)
	q.Set("contentType", contentType)
	q.Set("contentLength", strconv.Itoa(len(data)))
	endpoint := strings.TrimRight(tenantURL, "/") + uploadAttachmentPath + "?" + q.Encode()

	headers := map[string]string{
		"Content-Type": "application/octet-stream",
		"Accept":       "application/json",
	}
	resp, reqErr := transport.DoQuickREST(
		transport.WithStaleConnRetry(ctx),
		cfg,
		proxyURL,
		http.MethodPost,
		endpoint,
		bearerToken,
		headers,
		data,
		120*time.Second,
		transport.TLSOptions{},
	)
	if reqErr != nil {
		return "", "", false, abi.NewError(abi.ErrorCodeTransientTransport, "dataplane upload-attachment failed: "+reqErr.Error(), http.StatusBadGateway)
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed {
		return "", "", true, fmt.Errorf("dataplane upload-attachment returned HTTP %d", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", false, classifyQBSHTTPError("dataplane upload-attachment", resp.StatusCode, resp.Body)
	}

	var top map[string]any
	if err := json.Unmarshal(resp.Body, &top); err != nil {
		return "", "", false, abi.NewError(abi.ErrorCodeTransientTransport, "decode upload-attachment response: "+err.Error(), http.StatusBadGateway)
	}
	attID := findStringField(top, "attachmentId", "attachment_id", "id")
	if attID == "" {
		return "", "", false, abi.NewError(abi.ErrorCodeTransientTransport, "upload-attachment response missing attachmentId", http.StatusBadGateway)
	}
	return attID, findAttachmentPath(top), false, nil
}

func (u *Uploader) pollDataPlaneDLP(
	ctx context.Context,
	cfg config.Config,
	tenantURL, bearerToken, proxyURL, attachmentID string,
) error {
	interval := u.PollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	maxAttempts := u.MaxPollAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxPollAttempt
	}

	q := url.Values{}
	q.Set("attachmentId", attachmentID)
	endpoint := strings.TrimRight(tenantURL, "/") + dlpStatusPath + "?" + q.Encode()

	pollCtx, cancelPoll := context.WithTimeout(ctx, defaultDLPMaxDuration)
	defer cancelPoll()

	consecutiveNetErrs := 0
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if pollCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
		}
		resp, err := transport.DoQuickREST(
			transport.WithStaleConnRetry(pollCtx),
			cfg,
			proxyURL,
			http.MethodGet,
			endpoint,
			bearerToken,
			map[string]string{"Accept": "application/json"},
			nil,
			20*time.Second,
			transport.TLSOptions{},
		)
		if err != nil {
			if pollCtx.Err() != nil && ctx.Err() == nil {
				return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
			}
			consecutiveNetErrs++
			if ctx.Err() == nil && consecutiveNetErrs < 3 && attempt+1 < maxAttempts {
				timer := time.NewTimer(dlpRetryWait(attempt, interval))
				select {
				case <-pollCtx.Done():
					timer.Stop()
					if ctx.Err() != nil {
						return ctx.Err()
					}
					return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
				case <-timer.C:
				}
				continue
			}
			return abi.NewError(abi.ErrorCodeTransientTransport, "attachment-dlp-status request failed: "+err.Error(), http.StatusBadGateway)
		}
		consecutiveNetErrs = 0
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt+1 < maxAttempts {
			timer := time.NewTimer(dlpRetryWait(attempt, interval))
			select {
			case <-pollCtx.Done():
				timer.Stop()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
			case <-timer.C:
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return classifyQBSHTTPError("attachment-dlp-status", resp.StatusCode, resp.Body)
		}

		var obj map[string]any
		if err := json.Unmarshal(resp.Body, &obj); err != nil {
			return abi.NewError(abi.ErrorCodeTransientTransport, "decode attachment-dlp-status: "+err.Error(), http.StatusBadGateway)
		}
		done, err := evaluateDLPStatus(obj)
		if err != nil {
			return err
		}
		if done {
			return nil
		}

		if attempt+1 < maxAttempts {
			timer := time.NewTimer(dlpRetryWait(attempt, interval))
			select {
			case <-pollCtx.Done():
				timer.Stop()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
			case <-timer.C:
			}
		}
	}
	return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll timed out after %d attempts", attachmentID, maxAttempts), http.StatusGatewayTimeout)
}

// DeliverToThread binds an uploaded attachmentId to the target conversation thread via
// POST /integration/quick-work/qbs-event (invokeAgent -> files/upload/<threadId>) and
// populates Path + BoundOutOfBand for user_message.payload.attachments.
func (u *Uploader) DeliverToThread(
	ctx context.Context,
	cfg config.Config,
	tenantURL, bearerToken, proxyURL, threadID string,
	ref AttachmentRef,
) (AttachmentRef, error) {
	ctx = transport.WithStaleConnRetry(ctx) // binding an attachment to a thread is idempotent
	tid := strings.TrimSpace(threadID)
	attID := strings.TrimSpace(ref.AttachmentID)
	if tid == "" || attID == "" || strings.TrimSpace(ref.Path) != "" {
		return ref, nil
	}
	target := quickapi.Target{
		TenantURL:   tenantURL,
		BearerToken: bearerToken,
		ProxyURL:    proxyURL,
	}
	raw, status, apiBody, innerStatus, err := quickapi.InvokeAgentRPC(
		ctx, cfg, target, "files/upload/"+tid, http.MethodPost, nil,
		map[string]any{"attachmentId": attID},
	)
	if innerStatus == http.StatusNotFound || innerStatus == http.StatusMethodNotAllowed {
		return ref, nil
	}
	if innerStatus >= 400 {
		return ref, quickapi.StatusToABIError(innerStatus, "attachment files/upload inner", string(raw))
	}
	if err != nil {
		if status >= 200 && status < 300 {
			return ref, abi.NewError(abi.ErrorCodeTransientTransport, "decode attachment files/upload response: "+err.Error(), http.StatusBadGateway)
		}
		return ref, err
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		return ref, nil
	}
	if status < 200 || status >= 300 {
		return ref, classifyQBSHTTPError("attachment files/upload", status, raw)
	}
	serverPath := findAttachmentPath(apiBody)
	if serverPath == "" {
		return ref, abi.NewError(abi.ErrorCodeTransientTransport, "attachment files/upload response missing server path", http.StatusBadGateway)
	}
	ref.Path = serverPath
	ref.BoundOutOfBand = true
	return ref, nil
}

func (u *Uploader) initUpload(
	ctx context.Context,
	cfg config.Config,
	tenantURL, bearerToken, proxyURL, filename, contentType string,
	sizeBytes int64,
) (InitResult, error) {
	target := quickapi.Target{
		TenantURL:   tenantURL,
		BearerToken: bearerToken,
		ProxyURL:    proxyURL,
	}
	raw, status, apiBody, innerStatus, err := quickapi.InvokeAgentRPC(
		ctx, cfg, target, "attachments", http.MethodPost, nil,
		map[string]any{
			"filename":    filename,
			"contentType": contentType,
			"sizeBytes":   sizeBytes,
		},
	)
	if innerStatus >= 400 {
		return InitResult{}, quickapi.StatusToABIError(innerStatus, "attachment init inner", string(raw))
	}
	if err != nil {
		if status >= 200 && status < 300 {
			return InitResult{}, abi.NewError(abi.ErrorCodeTransientTransport, "decode attachment init response: "+err.Error(), http.StatusBadGateway)
		}
		return InitResult{}, err
	}
	if status < 200 || status >= 300 {
		return InitResult{}, classifyQBSHTTPError("attachment init", status, raw)
	}

	attachmentID := findStringField(apiBody, "attachmentId", "attachment_id", "id")
	uploadURL := findStringField(apiBody, "uploadUrl", "upload_url", "presignedUrl", "url")
	if attachmentID == "" || uploadURL == "" {
		return InitResult{}, abi.NewError(abi.ErrorCodeTransientTransport, "attachment init response missing attachmentId or uploadUrl", http.StatusBadGateway)
	}

	headers := map[string]string{}
	for _, k := range []string{"uploadHeaders", "headers", "requiredHeaders"} {
		if hm, ok := apiBody[k].(map[string]any); ok {
			for hk, hv := range hm {
				if hs, ok := hv.(string); ok && hs != "" {
					headers[hk] = hs
				}
			}
		}
	}

	return InitResult{
		AttachmentID:  attachmentID,
		UploadURL:     uploadURL,
		UploadHeaders: headers,
	}, nil
}

func isAllowedPresignedS3Header(name string) bool {
	lk := strings.ToLower(strings.TrimSpace(name))
	if lk == "" {
		return false
	}
	if strings.HasPrefix(lk, "x-amz-") {
		return true
	}
	switch lk {
	case "content-type", "content-md5", "content-disposition", "content-encoding", "content-language", "cache-control", "expires":
		return true
	default:
		return false
	}
}

func (u *Uploader) putBinary(
	ctx context.Context,
	cfg config.Config,
	proxyURL string,
	uploadURL string,
	extraHeaders map[string]string,
	data []byte,
) error {
	if strings.TrimSpace(proxyURL) == "" {
		proxyURL = cfg.ProxyURL
	}
	client, cleanup, cErr := transport.NewSafePinnedHTTPClientWithOptions(ctx, cfg, proxyURL, uploadURL, 60*time.Second, transport.SafeClientOptions{
		RequireHTTPS:              true,
		AllowFakeIP:               true,
		VerifiedProxyHostSuffixes: []string{"amazonaws.com", "amazonaws.com.cn", "aws.dev", "aws.com", "amazon.com"},
	})
	if cErr != nil {
		return abi.NewError(abi.ErrorCodeRequestScoped, "blocked unsafe attachment S3 PUT URL: "+cErr.Error(), http.StatusForbidden)
	}
	defer cleanup()
	client.CheckRedirect = func(*http.Request, []*http.Request) error {
		return fmt.Errorf("attachment S3 PUT redirects are not allowed")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, uploadURL, bytes.NewReader(data))
	if err != nil {
		return abi.NewError(abi.ErrorCodeRequestScoped, "build attachment S3 PUT request: "+err.Error(), http.StatusBadRequest)
	}
	req.ContentLength = int64(len(data))
	// Must use application/octet-stream unless explicitly dictated by signed uploadHeaders.
	req.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range extraHeaders {
		if !isAllowedPresignedS3Header(k) {
			continue
		}
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return abi.NewError(abi.ErrorCodeTransientTransport, "attachment S3 PUT failed: "+err.Error(), http.StatusBadGateway)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return classifyQBSHTTPError("attachment S3 PUT", resp.StatusCode, body)
	}
	return nil
}

func (u *Uploader) pollDLP(
	ctx context.Context,
	cfg config.Config,
	tenantURL, bearerToken, proxyURL, attachmentID string,
) error {
	interval := u.PollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}
	maxAttempts := u.MaxPollAttempts
	if maxAttempts <= 0 {
		maxAttempts = defaultMaxPollAttempt
	}

	target := quickapi.Target{
		TenantURL:   tenantURL,
		BearerToken: bearerToken,
		ProxyURL:    proxyURL,
	}
	extraQuery := map[string]string{"attachmentId": attachmentID}
	// CRITICAL: keep body as JSON object, never serialized JSON string.
	statusBody := map[string]any{"attachmentId": attachmentID}

	pollCtx, cancelPoll := context.WithTimeout(ctx, defaultDLPMaxDuration)
	defer cancelPoll()

	for attempt := 0; attempt < maxAttempts; attempt++ {
		if pollCtx.Err() != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
		}

		raw, status, apiBody, innerStatus, err := quickapi.InvokeAgentRPC(
			pollCtx, cfg, target, "attachments/status", http.MethodGet, extraQuery, statusBody,
		)
		if innerStatus >= 400 {
			return quickapi.StatusToABIError(innerStatus, "attachment dlp poll inner", string(raw))
		}
		if err != nil {
			if pollCtx.Err() != nil && ctx.Err() == nil {
				return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
			}
			if status >= 200 && status < 300 {
				return abi.NewError(abi.ErrorCodeTransientTransport, "decode attachment status response: "+err.Error(), http.StatusBadGateway)
			}
			return err
		}
		if status < 200 || status >= 300 {
			return classifyQBSHTTPError("attachment dlp poll", status, raw)
		}

		done, err := evaluateDLPStatus(apiBody)
		if err != nil {
			return err
		}
		if done {
			return nil
		}

		if attempt+1 < maxAttempts {
			timer := time.NewTimer(dlpRetryWait(attempt, interval))
			select {
			case <-pollCtx.Done():
				timer.Stop()
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll exceeded %s deadline", attachmentID, defaultDLPMaxDuration), http.StatusGatewayTimeout)
			case <-timer.C:
			}
		}
	}

	return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("attachment %s DLP poll timed out after %d attempts", attachmentID, maxAttempts), http.StatusGatewayTimeout)
}

func evaluateDLPStatus(obj map[string]any) (done bool, err error) {
	statusVal := strings.ToUpper(findStringField(obj, "dlpJobStatus", "status", "dlpStatus", "scanStatus", "state"))
	policyAction := strings.ToUpper(findStringField(obj, "policyAction", "action"))
	switch policyAction {
	case "BLOCK", "DENY", "QUARANTINE", "REJECT", "BLOCKED", "WARN":
		return true, abi.NewError(abi.ErrorCodeRequestScoped, "attachment blocked by DLP policy: "+policyAction, http.StatusBadRequest)
	}
	switch statusVal {
	case "COMPLETED":
		if policyAction != "" {
			switch policyAction {
			case "ALLOW", "ALLOWED", "PASS", "NONE", "SKIPPED":
			default:
				return true, abi.NewError(abi.ErrorCodeRequestScoped, "attachment DLP completed with non-allow policyAction: "+policyAction, http.StatusBadRequest)
			}
		}
		return true, nil
	case "CLEAN", "READY", "ACTIVE", "AVAILABLE", "SAFE", "PASSED", "SKIPPED", "NOT_APPLICABLE", "DISABLED":
		return true, nil
	case "FAILED", "REJECTED", "INFECTED", "BLOCKED", "ERROR", "MALICIOUS":
		reason := findStringField(obj, "reason", "errorMessage", "message")
		if reason == "" {
			reason = statusVal
		}
		return true, abi.NewError(abi.ErrorCodeRequestScoped, "attachment DLP rejected: "+abi.RedactText(reason), http.StatusBadRequest)
	case "":
		switch policyAction {
		case "ALLOW", "ALLOWED", "PASS":
			return true, nil
		}
	}
	return false, nil
}

func dlpRetryWait(attempt int, interval time.Duration) time.Duration {
	if attempt == 0 && interval > 500*time.Millisecond {
		return 500 * time.Millisecond
	}
	return interval
}

func findAttachmentPath(m map[string]any) string {
	if p := findStringField(m, "path", "serverPath", "workspace_path"); p != "" {
		return p
	}
	extractFromFiles := func(container map[string]any) string {
		files, ok := container["files"].([]any)
		if !ok {
			return ""
		}
		for _, item := range files {
			if fm, ok := item.(map[string]any); ok {
				if p := findStringField(fm, "path", "serverPath", "workspace_path"); p != "" {
					return p
				}
			}
		}
		return ""
	}
	if p := extractFromFiles(m); p != "" {
		return p
	}
	if data, ok := m["data"].(map[string]any); ok {
		if p := extractFromFiles(data); p != "" {
			return p
		}
	}
	return ""
}

func findStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if data, ok := m["data"].(map[string]any); ok {
		for _, k := range keys {
			if s, ok := data[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func classifyQBSHTTPError(op string, status int, raw []byte) *abi.Error {
	msg := abi.TruncateUTF8(op+" failed ("+http.StatusText(status)+"): "+abi.RedactText(strings.TrimSpace(string(raw))), 300)
	switch {
	case status == http.StatusUnauthorized:
		return abi.NewError(abi.ErrorCodeUnauthorized, msg, status)
	case status == http.StatusPaymentRequired:
		return abi.NewError(abi.ErrorCodeCredentialQuota, msg, status)
	case status == http.StatusForbidden:
		return abi.NewError(abi.ErrorCodeForbidden, msg, status)
	case status == http.StatusTooManyRequests:
		return abi.NewError(abi.ErrorCodeTransientRateLimit, msg, status)
	case status >= 500:
		return abi.NewError(abi.ErrorCodeTransientTransport, msg, status)
	default:
		return abi.NewError(abi.ErrorCodeRequestScoped, msg, status)
	}
}
