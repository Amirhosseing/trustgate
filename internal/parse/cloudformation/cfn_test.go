package cloudformation

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const cfnJSON = `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "AppRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "RoleName": "app-role",
        "AssumeRolePolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Principal": {"Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
            "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}
          }]
        },
        "ManagedPolicyArns": ["arn:aws:iam::aws:policy/AdministratorAccess"],
        "Policies": [{
          "PolicyName": "inline1",
          "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/x"}]
          }
        }]
      }
    },
    "ExtraPolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyName": "extra",
        "Roles": [{"Ref": "AppRole"}],
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [{"Effect": "Allow", "Action": "sqs:SendMessage", "Resource": "*"}]
        }
      }
    },
    "SharedManaged": {
      "Type": "AWS::IAM::ManagedPolicy",
      "Properties": {
        "ManagedPolicyName": "shared",
        "Roles": [{"Ref": "AppRole"}],
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [{"Effect": "Allow", "Action": "ec2:DescribeInstances", "Resource": "*"}]
        }
      }
    },
    "Bucket": {"Type": "AWS::S3::Bucket"}
  }
}`

const cfnYAML = `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  YamlRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: yaml-role
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal:
              Federated: arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com
            Action: sts:AssumeRoleWithWebIdentity
            Condition:
              StringEquals:
                token.actions.githubusercontent.com:aud: sts.amazonaws.com
                token.actions.githubusercontent.com:sub: repo:acme/payments:ref:refs/heads/main
  YamlPolicy:
    Type: AWS::IAM::RolePolicy
    Properties:
      RoleName: !Ref YamlRole
      PolicyName: yaml-inline
      PolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Action: sqs:SendMessage
            Resource: arn:aws:sqs:us-east-1:111122223333:queue
`

func writeCFN(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseDirJSONAndYAML(t *testing.T) {
	dir := t.TempDir()
	writeCFN(t, dir, "cfn/app.json", cfnJSON)
	writeCFN(t, dir, "cfn/app.yaml", cfnYAML)
	writeCFN(t, dir, "README.yaml", "name: not cloudformation\n")
	writeCFN(t, dir, "broken.json", "{not json")
	writeCFN(t, dir, ".github/workflows/ci.yml", "on: push\n")

	roles, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "broken.json") {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(roles) != 2 {
		t.Fatalf("roles = %d: %+v", len(roles), roles)
	}
	app, yamlRole := roles[0], roles[1]
	if app.Name != "app-role" || app.TrustError != "" {
		t.Fatalf("app role = %+v", app)
	}
	if app.Source != "cfn/app.json: AWS::IAM::Role.AppRole" {
		t.Errorf("app source = %q", app.Source)
	}
	if len(app.Trust.Statement) != 1 || app.Trust.Statement[0].Principal.Federated[0] == "" {
		t.Errorf("app trust = %+v", app.Trust)
	}
	if len(app.Policies) != 4 {
		t.Fatalf("app policies = %d: %+v", len(app.Policies), app.Policies)
	}
	wantKinds := []struct{ kind, name string }{
		{"managed", "AdministratorAccess"},
		{"inline", "inline1"},
		{"inline", "extra"},
		{"customer_managed", "shared"},
	}
	for i, want := range wantKinds {
		p := app.Policies[i]
		// Managed AWS policies have no inline document; inline/customer-managed must.
		needDoc := want.kind != "managed"
		if p.Kind != want.kind || p.Name != want.name || (needDoc && p.Document == nil) {
			t.Errorf("policy[%d] = %+v, want kind=%s name=%s", i, p, want.kind, want.name)
		}
	}

	if yamlRole.Name != "yaml-role" || yamlRole.TrustError != "" {
		t.Fatalf("yaml role = %+v", yamlRole)
	}
	st := yamlRole.Trust.Statement[0]
	if got := st.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(got) != 1 || got[0] != "repo:acme/payments:ref:refs/heads/main" {
		t.Errorf("yaml trust condition = %+v", st.Condition)
	}
	if len(yamlRole.Policies) != 1 || yamlRole.Policies[0].Kind != "inline" || yamlRole.Policies[0].Name != "yaml-inline" {
		t.Errorf("yaml policies = %+v", yamlRole.Policies)
	}
}

func TestCloudFormationWarnings(t *testing.T) {
	dir := t.TempDir()
	writeCFN(t, dir, "template.yaml", `AWSTemplateFormatVersion: '2010-09-09'
Resources:
  GeneratedRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Fn::Sub: '{"Version":"2012-10-17","Statement":[]}'
  AnotherRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: another-role
      AssumeRolePolicyDocument:
        Version: '2012-10-17'
        Statement:
          - Effect: Allow
            Principal: {Federated: 'arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com'}
            Action: sts:AssumeRoleWithWebIdentity
  OrphanPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: orphan
      Roles: [does-not-exist]
      PolicyDocument:
        Version: '2012-10-17'
        Statement: [{Effect: Allow, Action: 's3:GetObject', Resource: '*'}]
`)
	roles, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	warnText := strings.Join(warnings, "\n")
	for _, want := range []string{
		"RoleName is not a literal",
		"AssumeRolePolicyDocument: intrinsic function",
		"role \"does-not-exist\" could not be resolved",
	} {
		if !strings.Contains(warnText, want) {
			t.Errorf("warnings missing %q:\n%s", want, warnText)
		}
	}
	if len(roles) != 2 {
		t.Fatalf("roles = %d", len(roles))
	}
	var generated, another bool
	for _, r := range roles {
		if r.Name == "GeneratedRole" && r.TrustError != "" {
			generated = true
		}
		if r.Name == "another-role" && len(r.Trust.Statement) == 1 {
			another = true
		}
	}
	if !generated || !another {
		t.Errorf("roles = %+v", roles)
	}
}
