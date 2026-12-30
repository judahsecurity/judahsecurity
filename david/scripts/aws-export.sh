#!/usr/bin/env bash
# Saves the settings of an AWS account that David reviews, as JSON files.
#
#   AWS_PROFILE=audit david/scripts/aws-export.sh ./aws-settings
#   david run --material ./aws-settings ...
#
# Run it yourself, with a read-only role (AWS's SecurityAudit policy is enough).
# It only calls list, get and describe, and David never sees your AWS keys.
# A call you may not make is noted in errors.txt and skipped.
set -euo pipefail

out=${1:?usage: aws-export.sh <new folder>}
regions=${AWS_EXPORT_REGIONS:-$(aws ec2 describe-regions --query 'Regions[].RegionName' --output text)}
mkdir "$out"
umask 077

save() { # file, then the aws command
  local file=$1
  shift
  if ! aws "$@" --output json >"$out/$file.json" 2>>"$out/errors.txt"; then
    rm -f "$out/$file.json"
    echo "  not saved: aws $*" >>"$out/errors.txt"
  fi
}

save iam iam get-account-authorization-details
save iam-summary iam get-account-summary
save iam-password-policy iam get-account-password-policy

for b in $(aws s3api list-buckets --query 'Buckets[].Name' --output text); do
  save "s3-$b-policy" s3api get-bucket-policy --bucket "$b"
  save "s3-$b-status" s3api get-bucket-policy-status --bucket "$b"
  save "s3-$b-acl" s3api get-bucket-acl --bucket "$b"
  save "s3-$b-block" s3api get-public-access-block --bucket "$b"
done

for r in $regions; do
  save "$r-security-groups" ec2 describe-security-groups --region "$r"
  # User data often holds secrets and is not part of this answer.
  save "$r-instances" ec2 describe-instances --region "$r"
  save "$r-databases" rds describe-db-instances --region "$r"
  save "$r-load-balancers" elbv2 describe-load-balancers --region "$r"
  save "$r-kms" kms list-keys --region "$r"
  save "$r-clusters" eks list-clusters --region "$r"
  # Names only: the variables of functions often hold secrets.
  save "$r-functions" lambda list-functions --region "$r" \
    --query 'Functions[].{FunctionName:FunctionName,Role:Role,Runtime:Runtime}'
  for f in $(aws lambda list-functions --region "$r" --query 'Functions[].FunctionName' \
    --output text 2>>"$out/errors.txt"); do
    save "$r-function-$f-policy" lambda get-policy --region "$r" --function-name "$f"
  done
done
echo "saved in $out"
