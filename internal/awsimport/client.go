package awsimport

import (
	stdctx "context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Amirhosseing/trustgate/internal/model"
)

type modelPolicyDocument = model.PolicyDocument

func parsePolicyDocument(doc string) (*model.PolicyDocument, error) {
	d, err := model.ParsePolicy([]byte(doc))
	if err != nil {
		return nil, err
	}
	return &d, nil
}

const (
	// DefaultEndpoint is the AWS IAM global endpoint.
	DefaultEndpoint = "https://iam.amazonaws.com"
	// DefaultRegion is used for SigV4 credential scope when no region is given.
	DefaultRegion = "us-east-1"
	// DefaultAPIVersion is the IAM Query API version.
	DefaultAPIVersion = "2010-05-08"
)

// ClientOptions configures a read-only IAM client.
type ClientOptions struct {
	Credentials Credentials
	Region      string
	Endpoint    string // defaults to https://iam.amazonaws.com; tests point this at httptest
	HTTPClient  *http.Client
	Now         func() time.Time
	// MaxPages bounds pagination per List call (default 20).
	MaxPages int
	// UserAgent is sent with every request.
	UserAgent string
}

// Client is a read-only AWS IAM Query API client. It only calls List*/Get*
// operations with POST form-encoded bodies and never logs credentials.
type Client struct {
	opts ClientOptions
}

// NewClient validates options and returns a client.
func NewClient(opts ClientOptions) (*Client, error) {
	if opts.Credentials.AccessKeyID == "" || opts.Credentials.SecretAccessKey == "" {
		return nil, fmt.Errorf("AWS credentials are required")
	}
	if opts.Region == "" {
		opts.Region = DefaultRegion
	}
	if opts.Endpoint == "" {
		opts.Endpoint = DefaultEndpoint
	}
	opts.Endpoint = strings.TrimRight(opts.Endpoint, "/")
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 20 * time.Second}
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxPages <= 0 {
		opts.MaxPages = 20
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "trustgate-collect-aws"
	}
	return &Client{opts: opts}, nil
}

// apiError is returned for AWS Query API error responses. It carries only the
// error code and message, never request headers or credentials.
type apiError struct {
	Action  string
	Code    string
	Message string
	Status  int
}

func (e *apiError) Error() string {
	return fmt.Sprintf("IAM %s: %s: %s (HTTP %d)", e.Action, e.Code, e.Message, e.Status)
}

const maxResponseBytes = 8 << 20

// call performs one signed POST form-encoded Query API request and returns the
// raw response body (bounded).
func (c *Client) call(ctx stdctx.Context, action string, params url.Values) ([]byte, error) {
	if params == nil {
		params = url.Values{}
	}
	params.Set("Action", action)
	params.Set("Version", DefaultAPIVersion)
	// url.Values.Encode sorts keys and percent-encodes values; IAM accepts this
	// as the form body and it matches the canonical query encoding.
	body := []byte(params.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.Endpoint+"/", nil)
	if err != nil {
		return nil, err
	}
	// Use a fresh reader per attempt so signing covers the exact body bytes.
	req.Body = io.NopCloser(strings.NewReader(string(body)))
	req.ContentLength = int64(len(body))
	req.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(string(body))), nil }
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "text/xml")
	SignV4(req, body, c.opts.Credentials, c.opts.Region, "iam", c.opts.Now())

	resp, err := c.opts.HTTPClient.Do(req)
	if err != nil {
		// Never include the request (which carries the Authorization header).
		return nil, fmt.Errorf("IAM %s request failed: %w", action, sanitizeTransportError(err))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("IAM %s: read response: %w", action, err)
	}
	if len(data) > maxResponseBytes {
		return nil, fmt.Errorf("IAM %s: response exceeds %d bytes", action, maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		ae := parseErrorXML(action, data)
		ae.Status = resp.StatusCode
		return nil, ae
	}
	return data, nil
}

// sanitizeTransportError strips URL query/headers from net/http errors so a
// signed request can never leak into logs.
func sanitizeTransportError(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return fmt.Errorf("%s %s: %v", ue.Op, ue.URL, ue.Err)
	}
	return err
}

type errorResponse struct {
	Error struct {
		Code    string `xml:"Code"`
		Message string `xml:"Message"`
	} `xml:"Error"`
}

func parseErrorXML(action string, data []byte) *apiError {
	var er errorResponse
	_ = xml.Unmarshal(data, &er)
	code, msg := er.Error.Code, er.Error.Message
	if code == "" {
		// Some proxies return HTML/plain text; keep only a short bounded snippet.
		snippet := strings.TrimSpace(string(data))
		if len(snippet) > 200 {
			snippet = snippet[:200]
		}
		code = "UnknownError"
		msg = snippet
	}
	return &apiError{Action: action, Code: code, Message: msg}
}

// ---------------------------------------------------------------------------
// IAM operations
// ---------------------------------------------------------------------------

type listRolesResponse struct {
	Result struct {
		IsTruncated bool   `xml:"IsTruncated"`
		Marker      string `xml:"Marker"`
		Roles       []struct {
			RoleName                 string `xml:"RoleName"`
			Arn                      string `xml:"Arn"`
			Path                     string `xml:"Path"`
			RoleId                   string `xml:"RoleId"`
			CreateDate               string `xml:"CreateDate"`
			AssumeRolePolicyDocument string `xml:"AssumeRolePolicyDocument"`
		} `xml:"Roles>member"`
	} `xml:"ListRolesResult"`
}

type roleDetailResponse struct {
	Result struct {
		Role struct {
			RoleName                 string `xml:"RoleName"`
			Arn                      string `xml:"Arn"`
			Path                     string `xml:"Path"`
			RoleId                   string `xml:"RoleId"`
			CreateDate               string `xml:"CreateDate"`
			AssumeRolePolicyDocument string `xml:"AssumeRolePolicyDocument"`
		} `xml:"Role"`
	} `xml:"GetRoleResult"`
}

type listRolePoliciesResponse struct {
	Result struct {
		IsTruncated bool     `xml:"IsTruncated"`
		Marker      string   `xml:"Marker"`
		PolicyNames []string `xml:"PolicyNames>member"`
	} `xml:"ListRolePoliciesResult"`
}

type getRolePolicyResponse struct {
	Result struct {
		RoleName       string `xml:"RoleName"`
		PolicyName     string `xml:"PolicyName"`
		PolicyDocument string `xml:"PolicyDocument"`
	} `xml:"GetRolePolicyResult"`
}

type listAttachedRolePoliciesResponse struct {
	Result struct {
		IsTruncated      bool   `xml:"IsTruncated"`
		Marker           string `xml:"Marker"`
		AttachedPolicies []struct {
			PolicyName string `xml:"PolicyName"`
			PolicyArn  string `xml:"PolicyArn"`
		} `xml:"AttachedPolicies>member"`
	} `xml:"ListAttachedRolePoliciesResult"`
}

type getPolicyResponse struct {
	Result struct {
		Policy struct {
			PolicyName       string `xml:"PolicyName"`
			Arn              string `xml:"Arn"`
			DefaultVersionId string `xml:"DefaultVersionId"`
		} `xml:"Policy"`
	} `xml:"GetPolicyResult"`
}

type getPolicyVersionResponse struct {
	Result struct {
		PolicyVersion struct {
			VersionId        string `xml:"VersionId"`
			IsDefaultVersion bool   `xml:"IsDefaultVersion"`
			Document         string `xml:"Document"`
		} `xml:"PolicyVersion"`
	} `xml:"GetPolicyVersionResult"`
}

type listOIDCProvidersResponse struct {
	Result struct {
		IsTruncated bool     `xml:"IsTruncated"`
		Marker      string   `xml:"Marker"`
		URLs        []string `xml:"OpenIDConnectProviderList>member>Arn"`
	} `xml:"ListOpenIDConnectProvidersResult"`
}

type getOIDCProviderResponse struct {
	Result struct {
		URL            string   `xml:"Url"`
		ClientIDList   []string `xml:"ClientIDList>member"`
		ThumbprintList []string `xml:"ThumbprintList>member"`
	} `xml:"GetOpenIDConnectProviderResult"`
}

// ListRoles returns all role names, following pagination up to MaxPages.
func (c *Client) ListRoles(ctx stdctx.Context) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	marker := ""
	for page := 0; page < c.opts.MaxPages; page++ {
		params := url.Values{"MaxItems": {"1000"}}
		if marker != "" {
			params.Set("Marker", marker)
		}
		data, err := c.call(ctx, "ListRoles", params)
		if err != nil {
			return nil, err
		}
		var resp listRolesResponse
		if err := xml.Unmarshal(data, &resp); err != nil {
			return nil, fmt.Errorf("IAM ListRoles: decode response: %w", err)
		}
		for _, r := range resp.Result.Roles {
			if r.RoleName != "" && !seen[r.RoleName] {
				seen[r.RoleName] = true
				names = append(names, r.RoleName)
			}
		}
		if !resp.Result.IsTruncated || resp.Result.Marker == "" {
			sort.Strings(names)
			return names, nil
		}
		marker = resp.Result.Marker
	}
	return nil, fmt.Errorf("IAM ListRoles: pagination exceeded %d pages", c.opts.MaxPages)
}

// GetRole fetches one role's trust policy document.
func (c *Client) GetRole(ctx stdctx.Context, roleName string) (Role, error) {
	data, err := c.call(ctx, "GetRole", url.Values{"RoleName": {roleName}})
	if err != nil {
		return Role{}, err
	}
	var resp roleDetailResponse
	if err := xml.Unmarshal(data, &resp); err != nil {
		return Role{}, fmt.Errorf("IAM GetRole: decode response: %w", err)
	}
	r := Role{
		Name: resp.Result.Role.RoleName, ARN: resp.Result.Role.Arn, Path: resp.Result.Role.Path,
		RoleID: resp.Result.Role.RoleId, CreateDate: resp.Result.Role.CreateDate,
	}
	if r.Name == "" {
		r.Name = roleName
	}
	doc, err := url.QueryUnescape(resp.Result.Role.AssumeRolePolicyDocument)
	if err != nil {
		doc = resp.Result.Role.AssumeRolePolicyDocument
	}
	parsed, perr := parsePolicyDocument(doc)
	if perr != nil {
		r.TrustPolicyError = "trust policy is not valid policy JSON: " + perr.Error()
	} else {
		r.TrustPolicy = parsed
	}
	return r, nil
}

// ListRolePolicies returns inline policy names for a role (paginated).
func (c *Client) ListRolePolicies(ctx stdctx.Context, roleName string) ([]string, error) {
	var names []string
	seen := map[string]bool{}
	marker := ""
	for page := 0; page < c.opts.MaxPages; page++ {
		params := url.Values{"RoleName": {roleName}, "MaxItems": {"1000"}}
		if marker != "" {
			params.Set("Marker", marker)
		}
		data, err := c.call(ctx, "ListRolePolicies", params)
		if err != nil {
			return nil, err
		}
		var resp listRolePoliciesResponse
		if err := xml.Unmarshal(data, &resp); err != nil {
			return nil, fmt.Errorf("IAM ListRolePolicies: decode response: %w", err)
		}
		for _, n := range resp.Result.PolicyNames {
			if n != "" && !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		if !resp.Result.IsTruncated || resp.Result.Marker == "" {
			sort.Strings(names)
			return names, nil
		}
		marker = resp.Result.Marker
	}
	return nil, fmt.Errorf("IAM ListRolePolicies: pagination exceeded %d pages", c.opts.MaxPages)
}

// GetRolePolicy fetches one inline role policy document.
func (c *Client) GetRolePolicy(ctx stdctx.Context, roleName, policyName string) (Policy, error) {
	data, err := c.call(ctx, "GetRolePolicy", url.Values{"RoleName": {roleName}, "PolicyName": {policyName}})
	if err != nil {
		return Policy{}, err
	}
	var resp getRolePolicyResponse
	if err := xml.Unmarshal(data, &resp); err != nil {
		return Policy{}, fmt.Errorf("IAM GetRolePolicy: decode response: %w", err)
	}
	p := Policy{Name: policyName}
	doc, err := url.QueryUnescape(resp.Result.PolicyDocument)
	if err != nil {
		doc = resp.Result.PolicyDocument
	}
	parsed, perr := parsePolicyDocument(doc)
	if perr != nil {
		p.DocumentError = "inline policy is not valid policy JSON: " + perr.Error()
	} else {
		p.Document = parsed
	}
	return p, nil
}

// ListAttachedRolePolicies returns managed policies attached to a role (paginated).
func (c *Client) ListAttachedRolePolicies(ctx stdctx.Context, roleName string) ([]AttachedPolicy, error) {
	var out []AttachedPolicy
	seen := map[string]bool{}
	marker := ""
	for page := 0; page < c.opts.MaxPages; page++ {
		params := url.Values{"RoleName": {roleName}, "MaxItems": {"1000"}}
		if marker != "" {
			params.Set("Marker", marker)
		}
		data, err := c.call(ctx, "ListAttachedRolePolicies", params)
		if err != nil {
			return nil, err
		}
		var resp listAttachedRolePoliciesResponse
		if err := xml.Unmarshal(data, &resp); err != nil {
			return nil, fmt.Errorf("IAM ListAttachedRolePolicies: decode response: %w", err)
		}
		for _, ap := range resp.Result.AttachedPolicies {
			key := ap.PolicyArn + "|" + ap.PolicyName
			if ap.PolicyArn == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, AttachedPolicy{Name: ap.PolicyName, ARN: ap.PolicyArn})
		}
		if !resp.Result.IsTruncated || resp.Result.Marker == "" {
			sort.Slice(out, func(i, j int) bool {
				if out[i].ARN != out[j].ARN {
					return out[i].ARN < out[j].ARN
				}
				return out[i].Name < out[j].Name
			})
			return out, nil
		}
		marker = resp.Result.Marker
	}
	return nil, fmt.Errorf("IAM ListAttachedRolePolicies: pagination exceeded %d pages", c.opts.MaxPages)
}

// GetPolicy fetches policy metadata, including its default version id.
func (c *Client) GetPolicy(ctx stdctx.Context, policyArn string) (name, defaultVersion string, err error) {
	data, err := c.call(ctx, "GetPolicy", url.Values{"PolicyArn": {policyArn}})
	if err != nil {
		return "", "", err
	}
	var resp getPolicyResponse
	if err := xml.Unmarshal(data, &resp); err != nil {
		return "", "", fmt.Errorf("IAM GetPolicy: decode response: %w", err)
	}
	return resp.Result.Policy.PolicyName, resp.Result.Policy.DefaultVersionId, nil
}

// GetPolicyVersion fetches a policy version document.
func (c *Client) GetPolicyVersion(ctx stdctx.Context, policyArn, versionID string) (*modelPolicyDocument, error) {
	data, err := c.call(ctx, "GetPolicyVersion", url.Values{"PolicyArn": {policyArn}, "VersionId": {versionID}})
	if err != nil {
		return nil, err
	}
	var resp getPolicyVersionResponse
	if err := xml.Unmarshal(data, &resp); err != nil {
		return nil, fmt.Errorf("IAM GetPolicyVersion: decode response: %w", err)
	}
	doc, err := url.QueryUnescape(resp.Result.PolicyVersion.Document)
	if err != nil {
		doc = resp.Result.PolicyVersion.Document
	}
	parsed, perr := parsePolicyDocument(doc)
	if perr != nil {
		return nil, fmt.Errorf("policy version document is not valid policy JSON: %w", perr)
	}
	return parsed, nil
}

// ListOpenIDConnectProviders returns provider ARNs (paginated).
func (c *Client) ListOpenIDConnectProviders(ctx stdctx.Context) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	marker := ""
	for page := 0; page < c.opts.MaxPages; page++ {
		params := url.Values{"MaxItems": {"1000"}}
		if marker != "" {
			params.Set("Marker", marker)
		}
		data, err := c.call(ctx, "ListOpenIDConnectProviders", params)
		if err != nil {
			return nil, err
		}
		var resp listOIDCProvidersResponse
		if err := xml.Unmarshal(data, &resp); err != nil {
			return nil, fmt.Errorf("IAM ListOpenIDConnectProviders: decode response: %w", err)
		}
		for _, arn := range resp.Result.URLs {
			if arn != "" && !seen[arn] {
				seen[arn] = true
				out = append(out, arn)
			}
		}
		if !resp.Result.IsTruncated || resp.Result.Marker == "" {
			sort.Strings(out)
			return out, nil
		}
		marker = resp.Result.Marker
	}
	return nil, fmt.Errorf("IAM ListOpenIDConnectProviders: pagination exceeded %d pages", c.opts.MaxPages)
}

// GetOpenIDConnectProvider fetches one OIDC provider's details.
func (c *Client) GetOpenIDConnectProvider(ctx stdctx.Context, arn string) (OIDCProvider, error) {
	data, err := c.call(ctx, "GetOpenIDConnectProvider", url.Values{"OpenIDConnectProviderArn": {arn}})
	if err != nil {
		return OIDCProvider{}, err
	}
	var resp getOIDCProviderResponse
	if err := xml.Unmarshal(data, &resp); err != nil {
		return OIDCProvider{}, fmt.Errorf("IAM GetOpenIDConnectProvider: decode response: %w", err)
	}
	p := OIDCProvider{ARN: arn, URL: resp.Result.URL, ClientIDList: resp.Result.ClientIDList, ThumbprintList: resp.Result.ThumbprintList}
	sort.Strings(p.ClientIDList)
	sort.Strings(p.ThumbprintList)
	return p, nil
}

// Collect performs a read-only IAM inventory: ListRoles + GetRole, inline and
// attached policies with default policy documents, and OIDC providers. Only
// List*/Get* IAM calls are made. Individual policy read failures are recorded
// as warnings/errors on the role rather than aborting the whole collection.
func (c *Client) Collect(ctx stdctx.Context, collectedAt string) (*Import, error) {
	if collectedAt == "" {
		collectedAt = c.opts.Now().UTC().Format(time.RFC3339)
	}
	names, err := c.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	imp := &Import{
		Schema:      SchemaV1,
		Provider:    "aws",
		Region:      c.opts.Region,
		CollectedAt: collectedAt,
		Source:      "live",
		Roles:       []Role{},
	}
	policyCache := map[string]*AttachedPolicy{} // arn -> cached document
	for _, name := range names {
		role, err := c.GetRole(ctx, name)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("role %s: %v", name, err))
			continue
		}
		if imp.Account == "" {
			if acct := accountFromRoleARN(role.ARN); acct != "" {
				imp.Account = acct
			}
		}
		inlineNames, err := c.ListRolePolicies(ctx, name)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("role %s inline policies: %v", name, err))
		}
		for _, pn := range inlineNames {
			p, err := c.GetRolePolicy(ctx, name, pn)
			if err != nil {
				role.InlinePolicies = append(role.InlinePolicies, Policy{Name: pn, DocumentError: err.Error()})
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("role %s inline policy %s: %v", name, pn, err))
				continue
			}
			role.InlinePolicies = append(role.InlinePolicies, p)
		}
		attached, err := c.ListAttachedRolePolicies(ctx, name)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("role %s attached policies: %v", name, err))
		}
		for i := range attached {
			ap := attached[i]
			if cached, ok := policyCache[ap.ARN]; ok && cached != nil {
				ap.Document = cached.Document
				ap.DocumentError = cached.DocumentError
				role.AttachedPolicies = append(role.AttachedPolicies, ap)
				continue
			}
			// AWS managed policies (arn:...:iam::aws:policy/...) are read too so
			// the scan can see wildcard statements; failures are non-fatal.
			pname, ver, gerr := c.GetPolicy(ctx, ap.ARN)
			if gerr != nil {
				ap.DocumentError = gerr.Error()
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("role %s attached policy %s: %v", name, ap.ARN, gerr))
				policyCache[ap.ARN] = &AttachedPolicy{DocumentError: ap.DocumentError}
				role.AttachedPolicies = append(role.AttachedPolicies, ap)
				continue
			}
			if pname != "" {
				ap.Name = pname
			}
			if ver != "" {
				doc, derr := c.GetPolicyVersion(ctx, ap.ARN, ver)
				if derr != nil {
					ap.DocumentError = derr.Error()
					imp.Warnings = append(imp.Warnings, fmt.Sprintf("role %s attached policy %s version %s: %v", name, ap.ARN, ver, derr))
					policyCache[ap.ARN] = &AttachedPolicy{DocumentError: ap.DocumentError}
				} else {
					ap.Document = doc
					policyCache[ap.ARN] = &AttachedPolicy{Document: doc}
				}
			} else {
				ap.DocumentError = "policy has no default version"
				policyCache[ap.ARN] = &AttachedPolicy{DocumentError: ap.DocumentError}
			}
			role.AttachedPolicies = append(role.AttachedPolicies, ap)
		}
		imp.Roles = append(imp.Roles, role)
	}

	providerARNs, err := c.ListOpenIDConnectProviders(ctx)
	if err != nil {
		imp.Warnings = append(imp.Warnings, fmt.Sprintf("OIDC providers: %v", err))
	} else {
		for _, arn := range providerARNs {
			p, err := c.GetOpenIDConnectProvider(ctx, arn)
			if err != nil {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("OIDC provider %s: %v", arn, err))
				continue
			}
			imp.OIDCProviders = append(imp.OIDCProviders, p)
		}
	}
	sort.Strings(imp.Warnings)
	return imp, nil
}

func accountFromRoleARN(arn string) string {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) >= 5 && len(parts[4]) == 12 {
		return parts[4]
	}
	return ""
}

// Marshal renders the import deterministically.
func (i *Import) Marshal() ([]byte, error) {
	b, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
