#!/usr/bin/env bash
# Produce security events for the dashboard test.
#   normal   : a few harmless security group changes
#   guardduty: a burst of GuardDuty sample findings (some high severity)
#   sg       : a burst of security group changes (tampering)
set -euo pipefail
MODE="${1:-normal}"
export AWS_DEFAULT_REGION="${AWS_DEFAULT_REGION:-us-east-1}"
VPC="$(aws ec2 describe-vpcs --filters "Name=tag:Name,Values=secureapp-vpc" --query "Vpcs[0].VpcId" --output text)"

sg_cycle() {                       # one create + one delete = 2 events
  local sg
  sg="$(aws ec2 create-security-group --group-name "test-$RANDOM$RANDOM" --description test \
        --vpc-id "$VPC" --query GroupId --output text)"
  aws ec2 delete-security-group --group-id "$sg"
}

case "$MODE" in
  normal)
    for _ in 1 2; do sg_cycle; done ;;
  guardduty)
    DET="$(aws guardduty list-detectors --query "DetectorIds[0]" --output text)"
    TYPES=("Backdoor:EC2/C&CActivity.B!DNS" "CryptoCurrency:EC2/BitcoinTool.B!DNS" "Trojan:EC2/BlackholeTraffic"
           "Recon:EC2/PortProbeUnprotectedPort" "UnauthorizedAccess:EC2/SSHBruteForce" "Backdoor:EC2/Spambot"
           "Trojan:EC2/DNSDataExfiltration" "Impact:EC2/WinRMBruteForce")
    for _ in 1 2; do
      aws guardduty create-sample-findings --detector-id "$DET" --finding-types "${TYPES[@]}"
    done ;;
  sg)
    for _ in $(seq 1 8); do sg_cycle; done ;;
  *) echo "usage: $0 normal|guardduty|sg"; exit 1 ;;
esac
echo "Done ($MODE). Events reach S3 in about 1 to 5 minutes."
