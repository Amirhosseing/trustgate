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

func TestFnSubPolicyDocuments(t *testing.T) {
	dir := t.TempDir()
	writeCFN(t, dir, "sub.json", `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Parameters": {
    "Repo": {"Type": "String", "Default": "acme/payments"},
    "Aud": {"Type": "String", "Default": "sts.amazonaws.com"},
    "ProviderArn": {"Type": "String", "Default": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},
    "BranchParam": {"Type": "String", "Default": "main"}
  },
  "Resources": {
    "DeployRole": {
      "Type": "AWS::IAM::Role",
      "Properties": {
        "RoleName": "deploy-role",
        "AssumeRolePolicyDocument": {
          "Fn::Sub": [
            "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"Federated\":\"${ProviderArn}\"},\"Action\":\"sts:AssumeRoleWithWebIdentity\",\"Condition\":{\"StringEquals\":{\"token.actions.githubusercontent.com:aud\":\"${Aud}\",\"token.actions.githubusercontent.com:sub\":\"repo:${Repo}:ref:refs/heads/${Branch}\"}},\"Sid\":\"sub-${!Escaped}\"}]}",
            {
              "ProviderArn": {"Ref": "ProviderArn"},
              "Branch": {"Ref": "BranchParam"}
            }
          ]
        },
        "Policies": [{
          "PolicyName": "inline-sub",
          "PolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [{
              "Effect": "Allow",
              "Action": "s3:GetObject",
              "Resource": {"Fn::Sub": "arn:aws:s3:::${BucketName}/*"}
            }]
          }
        }]
      }
    },
    "BucketName": {
      "Type": "AWS::S3::Bucket",
      "Properties": {"BucketName": "acme-releases"}
    },
    "AssumePolicy": {
      "Type": "AWS::IAM::Policy",
      "Properties": {
        "PolicyName": "assume-target",
        "Roles": [{"Ref": "DeployRole"}],
        "PolicyDocument": {
          "Version": "2012-10-17",
          "Statement": [{
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Resource": {"Fn::Sub": "${DeployRole.Arn}"}
          }]
        }
      }
    }
  }
}`)
	writeCFN(t, dir, "sub.yaml", `AWSTemplateFormatVersion: '2010-09-09'
Parameters:
  Repo:
    Type: String
    Default: acme/payments
  BucketParam:
    Type: String
    Default: yaml-bucket
Resources:
  YamlSubRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: yaml-sub-role
      AssumeRolePolicyDocument: !Sub
        - |
          {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:${AWS::Partition}:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com","token.actions.githubusercontent.com:sub":"repo:${Repo}:ref:refs/heads/${Branch}"}}}]}
        - Branch: main
      Policies:
        - PolicyName: short-sub
          PolicyDocument:
            Fn::Sub:
              - |
                {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::${Bucket}/*"}]}
              - Bucket: !Ref BucketParam
  YamlBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: yaml-bucket
  UnresolvedRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: unresolved-role
      AssumeRolePolicyDocument:
        Fn::Sub: |
          {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::${AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:${Repo}:ref:refs/heads/main"}}}]}
`)

	roles, warnings, err := ParseDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "sub.yaml: Fn::Sub placeholder(s) not resolved offline: ${AWS::AccountId}") {
		t.Fatalf("warnings = %v", warnings)
	}
	if len(roles) != 3 {
		t.Fatalf("roles = %d: %+v", len(roles), roles)
	}
	byName := map[string]int{}
	for i, r := range roles {
		byName[r.Name] = i
		if r.TrustError != "" {
			t.Errorf("%s: trust error: %s", r.Name, r.TrustError)
		}
	}
	deploy := roles[byName["deploy-role"]]
	st := deploy.Trust.Statement[0]
	if st.Sid != "sub-${Escaped}" {
		t.Errorf("escaped literal sid = %q", st.Sid)
	}
	if got := st.Principal.Federated; len(got) != 1 || got[0] != "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" {
		t.Errorf("federated = %v", got)
	}
	if got := st.Condition["StringEquals"]["token.actions.githubusercontent.com:aud"]; len(got) != 1 || got[0] != "sts.amazonaws.com" {
		t.Errorf("aud = %v", got)
	}
	if got := st.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(got) != 1 || got[0] != "repo:acme/payments:ref:refs/heads/main" {
		t.Errorf("sub = %v", got)
	}
	if len(deploy.Policies) != 2 {
		t.Fatalf("deploy policies = %+v", deploy.Policies)
	}
	if res := deploy.Policies[0].Document.Statement[0].Resource; len(res) != 1 || res[0] != "arn:aws:s3:::acme-releases/*" {
		t.Errorf("nested Fn::Sub resource = %v", res)
	}
	if res := deploy.Policies[1].Document.Statement[0].Resource; len(res) != 1 || res[0] != "arn:aws:iam::<unknown-account>:role/deploy-role" {
		t.Errorf("role attribute resource = %v", res)
	}

	yamlRole := roles[byName["yaml-sub-role"]]
	if yamlRole.TrustError != "" || len(yamlRole.Trust.Statement) != 1 {
		t.Fatalf("yaml sub role = %+v", yamlRole)
	}
	yst := yamlRole.Trust.Statement[0]
	if got := yst.Principal.Federated; len(got) != 1 || got[0] != "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com" {
		t.Errorf("yaml federated = %v", got)
	}
	if got := yst.Condition["StringEquals"]["token.actions.githubusercontent.com:sub"]; len(got) != 1 || got[0] != "repo:acme/payments:ref:refs/heads/main" {
		t.Errorf("yaml sub = %v", got)
	}
	if len(yamlRole.Policies) != 1 {
		t.Fatalf("yaml policies = %+v", yamlRole.Policies)
	}
	if res := yamlRole.Policies[0].Document.Statement[0].Resource; len(res) != 1 || res[0] != "arn:aws:s3:::yaml-bucket/*" {
		t.Errorf("yaml nested Fn::Sub resource = %v", res)
	}

	unresolved := roles[byName["unresolved-role"]]
	if got := unresolved.Trust.Statement[0].Principal.Federated; len(got) != 1 || got[0] != "arn:aws:iam::${AWS::AccountId}:oidc-provider/token.actions.githubusercontent.com" {
		t.Errorf("unresolved placeholder should stay literal: %v", got)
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
        Fn::Join:
          - ''
          - ['{"Version":"2012-10-17","Statement":[]}']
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
		"AssumeRolePolicyDocument:",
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
