package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/spf13/viper"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/term"
)

func main() {
	var (
		configPath  = flag.String("config", "ipfixer.yaml", "Path to YAML config file.")
		dryRunFlag  = flag.Bool("dry-run", false, "If set, overrides config and runs without making changes.")
		versionFlag = flag.Bool("version", false, "Print version and exit.")
	)
	flag.Parse()
	if *versionFlag {
		fmt.Println(version)
		return
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	if flagWasSet("dry-run") {
		cfg.DryRun = *dryRunFlag
	}
	if err := applyEncryptedCreds(&cfg); err != nil {
		log.Fatalf("failed to load encrypted AWS credentials: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()

	publicIP, err := fetchPublicIP(ctx, cfg.IPURL, cfg.Timeout)
	if err != nil {
		log.Fatalf("failed to fetch public IP: %v", err)
	}
	cidr := publicIP + "/32"

	if cfg.Verbose {
		log.Printf("Public IP detected: %s (CIDR %s)", publicIP, cidr)
		log.Printf("Security Group: %s", cfg.SecurityGroupID)
	}

	// Load AWS config (supports env vars, ~/.aws/config, IAM role, etc.)
	var awsCfg aws.Config
	if cfg.Region != "" {
		awsCfg, err = config.LoadDefaultConfig(ctx, config.WithRegion(cfg.Region))
	} else {
		awsCfg, err = config.LoadDefaultConfig(ctx)
	}
	if err != nil {
		log.Fatalf("failed to load AWS config: %v", err)
	}

	ec2c := ec2.NewFromConfig(awsCfg)

	ids := cfg.RuleIDs

	// Fetch existing rules so we can print what changes.
	existing, err := describeRules(ctx, ec2c, ids)
	if err != nil {
		log.Fatalf("failed to describe rules: %v", err)
	}

	for _, r := range existing {
		if r.GroupId == nil || *r.GroupId != cfg.SecurityGroupID {
			log.Fatalf("rule %s does not belong to sg %s (belongs to %s)",
				aws.ToString(r.SecurityGroupRuleId), cfg.SecurityGroupID, aws.ToString(r.GroupId))
		}
		if aws.ToBool(r.IsEgress) {
			log.Fatalf("rule %s is an egress rule; this script expects ingress rules", aws.ToString(r.SecurityGroupRuleId))
		}
		// We only update IPv4 CIDR rules. (If you have PrefixListId or referenced SG, handle separately.)
		if r.CidrIpv4 == nil || *r.CidrIpv4 == "" {
			log.Fatalf("rule %s has no CidrIpv4 (it may be using a prefix list / SG reference / IPv6): cannot update safely",
				aws.ToString(r.SecurityGroupRuleId))
		}
	}

	// Show planned changes.
	for _, r := range existing {
		log.Printf("Rule %s: %s:%d-%d %s -> %s",
			aws.ToString(r.SecurityGroupRuleId),
			aws.ToString(r.IpProtocol),
			aws.ToInt32(r.FromPort),
			aws.ToInt32(r.ToPort),
			aws.ToString(r.CidrIpv4),
			cidr,
		)
	}

	if cfg.DryRun {
		log.Printf("Dry run enabled; exiting without changes.")
		return
	}

	updates := make([]types.SecurityGroupRuleUpdate, 0, len(ids))
	for _, id := range ids {
		updates = append(updates, types.SecurityGroupRuleUpdate{
			SecurityGroupRuleId: aws.String(id),
			SecurityGroupRule: &types.SecurityGroupRuleRequest{
				// The key line: update CIDR
				CidrIpv4: aws.String(cidr),
				// Optional: keep description as-is by not setting it.
				// If you set Description here, it overwrites.
			},
		})
	}

	_, err = ec2c.ModifySecurityGroupRules(ctx, &ec2.ModifySecurityGroupRulesInput{
		GroupId:            aws.String(cfg.SecurityGroupID),
		SecurityGroupRules: updates,
	})
	if err != nil {
		log.Fatalf("ModifySecurityGroupRules failed: %v", err)
	}

	log.Printf("Updated %d rule(s) to %s", len(ids), cidr)
}

type AppConfig struct {
	Region          string        `mapstructure:"region"`
	SecurityGroupID string        `mapstructure:"security_group_id"`
	RuleIDs         []string      `mapstructure:"rule_ids"`
	IPURL           string        `mapstructure:"ip_url"`
	Timeout         time.Duration `mapstructure:"timeout"`
	DryRun          bool          `mapstructure:"dry_run"`
	Verbose         bool          `mapstructure:"verbose"`
	AWS             AWSConfig     `mapstructure:"aws"`
}

type AWSConfig struct {
	AccessKeyEncrypted string `mapstructure:"access_key_encrypted"`
	SecretKeyEncrypted string `mapstructure:"secret_key_encrypted"`
	SessionTokenEnc    string `mapstructure:"session_token_encrypted"`
}

func loadConfig(path string) (AppConfig, error) {
	v := viper.New()
	v.SetConfigFile(path)
	v.SetConfigType("yaml")

	v.SetDefault("ip_url", "https://checkip.amazonaws.com")
	v.SetDefault("timeout", 10*time.Second)
	v.SetDefault("dry_run", false)
	v.SetDefault("verbose", true)

	if err := v.ReadInConfig(); err != nil {
		return AppConfig{}, err
	}

	var cfg AppConfig
	if err := v.Unmarshal(&cfg); err != nil {
		return AppConfig{}, err
	}

	if cfg.SecurityGroupID == "" || len(cfg.RuleIDs) == 0 {
		return AppConfig{}, fmt.Errorf("security_group_id and rule_ids are required")
	}
	if cfg.Region != "" {
		if err := validateRegion(cfg.Region); err != nil {
			return AppConfig{}, err
		}
	}

	return cfg, nil
}

func fetchPublicIP(ctx context.Context, url string, timeout time.Duration) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return "", fmt.Errorf("ip service returned %s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(b))
	parsed := net.ParseIP(ip)
	if parsed == nil || parsed.To4() == nil {
		return "", fmt.Errorf("invalid IPv4 returned: %q", ip)
	}
	return ip, nil
}

func describeRules(ctx context.Context, c *ec2.Client, ruleIDs []string) ([]types.SecurityGroupRule, error) {
	out, err := c.DescribeSecurityGroupRules(ctx, &ec2.DescribeSecurityGroupRulesInput{
		SecurityGroupRuleIds: ruleIDs,
	})
	if err != nil {
		return nil, err
	}
	return out.SecurityGroupRules, nil
}

var regionRe = regexp.MustCompile(`^[a-z]{2}(?:-[a-z0-9]+)+-\\d+$`)

func validateRegion(region string) error {
	if !regionRe.MatchString(region) {
		return fmt.Errorf("invalid region %q (expected like \"sa-east-1\")", region)
	}
	return nil
}

const (
	encVersion = "v1:"
	saltLen    = 16
	keyLen     = 32

	scryptN = 32768
	scryptR = 8
	scryptP = 1
)

func applyEncryptedCreds(cfg *AppConfig) error {
	accessEnc := strings.TrimSpace(cfg.AWS.AccessKeyEncrypted)
	secretEnc := strings.TrimSpace(cfg.AWS.SecretKeyEncrypted)
	sessionEnc := strings.TrimSpace(cfg.AWS.SessionTokenEnc)
	if accessEnc == "" && secretEnc == "" && sessionEnc == "" {
		return nil
	}
	if accessEnc == "" || secretEnc == "" {
		return fmt.Errorf("aws.access_key_encrypted and aws.secret_key_encrypted must both be set")
	}

	password, err := promptPasswordOnce("AWS credentials password: ")
	if err != nil {
		return err
	}

	accessKey, err := decryptString(accessEnc, password)
	if err != nil {
		return fmt.Errorf("access_key_encrypted: %w", err)
	}
	secretKey, err := decryptString(secretEnc, password)
	if err != nil {
		return fmt.Errorf("secret_key_encrypted: %w", err)
	}

	if err := os.Setenv("AWS_ACCESS_KEY_ID", accessKey); err != nil {
		return err
	}
	if err := os.Setenv("AWS_SECRET_ACCESS_KEY", secretKey); err != nil {
		return err
	}
	if sessionEnc != "" {
		sessionToken, err := decryptString(sessionEnc, password)
		if err != nil {
			return fmt.Errorf("session_token_encrypted: %w", err)
		}
		if err := os.Setenv("AWS_SESSION_TOKEN", sessionToken); err != nil {
			return err
		}
	}
	return nil
}

func promptPasswordOnce(label string) ([]byte, error) {
	_, _ = fmt.Fprint(os.Stderr, label)
	p, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(p)) == 0 {
		return nil, errors.New("password cannot be empty")
	}
	return p, nil
}

func decryptString(enc string, password []byte) (string, error) {
	if !strings.HasPrefix(enc, encVersion) {
		return "", fmt.Errorf("unsupported encryption version (expected %q prefix)", encVersion)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, encVersion))
	if err != nil {
		return "", err
	}
	if len(raw) < saltLen+1 {
		return "", errors.New("encrypted payload too short")
	}

	salt := raw[:saltLen]
	key, err := scrypt.Key(password, salt, scryptN, scryptR, scryptP, keyLen)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonceSize := gcm.NonceSize()
	if len(raw) < saltLen+nonceSize+1 {
		return "", errors.New("encrypted payload too short")
	}
	nonce := raw[saltLen : saltLen+nonceSize]
	ciphertext := raw[saltLen+nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

func flagWasSet(name string) bool {
	wasSet := false
	flag.CommandLine.Visit(func(f *flag.Flag) {
		if f.Name == name {
			wasSet = true
		}
	})
	return wasSet
}

var version = "dev"
