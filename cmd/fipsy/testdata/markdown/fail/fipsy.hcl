# A block for a dependency, which fipsy doesn't scan yet, so it matches no
# use, and an expired block, which waives nothing.
waiver "dependency-checksums" {
  package  = "github.com/aws/aws-sdk-go-v2/service/internal/checksum"
  category = "non-security"
  reason   = "Integrity checksums that the S3 API requires."
  owner    = "@platform"
}

waiver "old-md5" {
  uses     = ["crypto/md5.Sum"]
  category = "legacy"
  reason   = "Reads checksums written before the migration."
  owner    = "@app-team"
  expires  = "2026-06-30"
}
