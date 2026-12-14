waiver "cache-keys" {
  package  = "pass"
  uses     = ["crypto/sha1.Sum"]
  category = "non-security"
  reason   = "Cache keys, not a security use."
  owner    = "@app-team"
  expires  = "2099-12-31"
}
