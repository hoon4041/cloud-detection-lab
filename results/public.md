# 공개 데이터셋 결과

출처: https://github.com/splunk/attack_data (커밋 `5950536c6392deaf5332da997ce41c48f4ac4e05`, Apache-2.0)

| 데이터셋 묶음 | 데이터셋 수 | 내 규칙 (행위 지정) | SigmaHQ (행위 지정) | 내 규칙 (모든 경보) | SigmaHQ (모든 경보) |
|---|---|---|---|---|---|
| 내 규칙이 노리는 행위 | 9 | 9 | 4 | 9 | 7 |
| 노리지 않지만 이벤트 하나로 보이는 공격 | 31 | 0 | 9 | 0 | 23 |
| 여러 이벤트를 묶어야 보이는 공격 | 14 | 2 | 6 | 2 | 11 |
| 전체 | 54 | 11 | 19 | 11 | 41 |

✅ 행위(eventName)를 지정한 규칙이 공격 이벤트를 잡음 · △ 누가 호출했는지만 보는 규칙이 울림(예: 역할로 실행한 모든 이벤트) · ❌ 울린 규칙 없음

## 내 규칙이 노리는 행위

| 데이터셋 | 내 규칙 | SigmaHQ |
|---|---|---|
| T1078/aws_createaccesskey | ✅ Access key created for a different IAM user | ✅ AWS IAM Backdoor Users Keys, AWS STS AssumeRole Misuse |
| T1078/aws_createloginprofile | ✅ Console password created or changed for a different IAM user | ❌ |
| T1078/aws_updateloginprofile | ✅ Console password created or changed for a different IAM user | ✅ AWS User Login Profile Was Modified |
| T1098.003/aws_iam_role_created_with_external_trust | ✅ IAM role trust policy grants an external AWS account | ❌ |
| T1530/aws_s3_public_bucket | ✅ S3 bucket made public through an ACL | △ AWS STS AssumeRole Misuse |
| T1555.006/aws_anomalous_secrets_manager_batch_retrieval | ✅ Secrets Manager secret value retrieved | △ AWS STS AssumeRole Misuse |
| T1562.008/put_bucketlifecycle | ✅ S3 lifecycle rule set on a bucket (possible CloudTrail log expiry) | △ AWS STS AssumeRole Misuse |
| T1562.008/stop_delete_cloudtrail | ✅ CloudTrail logging stopped, deleted or narrowed | ✅ AWS CloudTrail Important Change |
| T1562.008/update_cloudtrail | ✅ CloudTrail trail settings changed | ✅ AWS CloudTrail Important Change |

## 노리지 않지만 이벤트 하나로 보이는 공격

| 데이터셋 | 내 규칙 | SigmaHQ |
|---|---|---|
| T1078/aws_create_policy_version | ❌ | △ AWS STS AssumeRole Misuse |
| T1078/aws_setdefaultpolicyversion | ❌ | ❌ |
| T1078.004/aws_login_sfa | ❌ | ✅ AWS Root Credentials, AWS Successful Console Login Without MFA |
| T1087.004/aws_invoke_model_access_denied | ❌ | △ AWS STS AssumeRole Misuse |
| T1098/aws_iam_delete_policy | ❌ | △ AWS STS AssumeRole Misuse |
| T1098/aws_iam_failure_group_deletion | ❌ | ❌ |
| T1098/aws_iam_successful_group_deletion | ❌ | △ AWS STS AssumeRole Misuse |
| T1110.001/aws_login_failure | ❌ | ✅ AWS ConsoleLogin Failed Authentication |
| T1110.002/aws_rds_password_reset | ❌ | ✅ AWS RDS Master Password Change, AWS STS AssumeRole Misuse |
| T1119/aws_exfil_datasync | ❌ | △ AWS STS AssumeRole Misuse |
| T1201/aws_password_policy | ❌ | △ AWS Root Credentials |
| T1204/aws_updatelambdafunctioncode | ❌ | ❌ |
| T1204.003/aws_ecr_container_upload | ❌ | ❌ |
| T1485/aws_delete_knowledge_base | ❌ | △ AWS STS AssumeRole Misuse |
| T1486/aws_kms_key | ❌ | △ AWS STS AssumeRole Misuse |
| T1486/s3_file_encryption | ❌ | ❌ |
| T1490/aws_bucket_version | ❌ | △ AWS STS AssumeRole Misuse |
| T1537/aws_ami_shared_public | ❌ | △ AWS STS AssumeRole Misuse |
| T1537/aws_snapshot_exfil | ❌ | ✅ AWS STS AssumeRole Misuse, AWS Snapshot Backup Exfiltration |
| T1552/aws_getpassworddata | ❌ | △ AWS STS AssumeRole Misuse |
| T1556.006/aws_new_mfa_method_registered_for_user | ❌ | △ AWS Root Credentials |
| T1562.007/aws_create_acl | ❌ | ✅ AWS STS AssumeRole Misuse, New Network ACL Entry Added |
| T1562.007/aws_delete_acl | ❌ | △ AWS STS AssumeRole Misuse |
| T1562.008/aws_bedrock_delete_guardrails | ❌ | ✅ AWS Bedrock Guardrail Deleted, AWS STS AssumeRole Misuse |
| T1562.008/aws_bedrock_delete_model_invocation_logging | ❌ | ❌ |
| T1562.008/aws_delete_security_services | ❌ | ❌ |
| T1562.008/delete_cloudwatch_log_group | ❌ | ❌ |
| T1578.005/aws_authorize_security_group | ❌ | ✅ Ingress/Egress Security Group Modification |
| T1578.005/aws_ec2_startup_script_modification | ❌ | ✅ AWS EC2 Startup Shell Script Change, AWS STS AssumeRole Misuse |
| T1621/aws_failed_mfa | ❌ | ✅ AWS ConsoleLogin Failed Authentication, AWS Root Credentials |
| T1621/aws_mfa_disabled | ❌ | △ AWS Root Credentials |

## 여러 이벤트를 묶어야 보이는 공격

| 데이터셋 | 내 규칙 | SigmaHQ |
|---|---|---|
| T1021.008/aws_ec2_multiple_ssh_public_keys_uploaded | ❌ | △ AWS STS AssumeRole Misuse |
| T1087.004/aws_iam_discovery_sequence | ❌ | △ AWS STS AssumeRole Misuse |
| T1110.003/aws_mulitple_failed_console_login | ❌ | ✅ AWS ConsoleLogin Failed Authentication |
| T1110.003/aws_multiple_login_fail_per_user | ❌ | ✅ AWS ConsoleLogin Failed Authentication |
| T1185/aws_concurrent_sessions_from_different_ips | ❌ | △ AWS Root Credentials |
| T1485/decommissioned_buckets | ❌ | ✅ AWS Bucket Deleted |
| T1526/aws_security_scanner | ❌ | ❌ |
| T1530/aws_cloudwatch_logs_high_volume_retrieval | ❌ | △ AWS STS AssumeRole Misuse |
| T1530/aws_exfil_high_no_getobject | ❌ | ❌ |
| T1580/aws_bedrock_list_foundation_model_failures | ❌ | ❌ |
| T1580/aws_iam_accessdenied_discovery_events | ✅ SES account enumeration | ✅ Potential Bucket Enumeration on AWS |
| T1580/aws_iam_assume_role_policy_brute_force | ❌ | △ AWS STS AssumeRole Misuse |
| T1580/aws_iam_excessive_list_command_usage | ✅ SES account enumeration | ✅ Potential Bucket Enumeration on AWS |
| T1586.003/aws_console_login_multiple_ips | ❌ | ✅ AWS ConsoleLogin Failed Authentication, AWS Root Credentials, AWS Successful Console Login Without MFA |

## 정답이 아닌 이벤트에 울린 경보

배경 이벤트가 정상인지 확인된 데이터가 아니므로 오탐으로 세지 않고 따로 적습니다.

| 데이터셋 | 내 규칙 | SigmaHQ |
|---|---|---|
| T1078/aws_createaccesskey | 0 | 3 |
| T1078/aws_createloginprofile | 0 | 62 |
| T1485/decommissioned_buckets | 1 | 1 |
| T1486/aws_kms_key | 0 | 665 |
| T1562.007/aws_create_acl | 0 | 13080 |
| T1562.007/aws_delete_acl | 0 | 13086 |
| T1562.008/delete_cloudwatch_log_group | 3 | 3 |
| T1562.008/update_cloudtrail | 1 | 2 |
| T1578.005/aws_ec2_startup_script_modification | 0 | 1 |

## 제외한 데이터셋

- aws_saml_access_by_provider_user_and_principal: aggregated Splunk search results, no original CloudTrail records
- aws_saml_update_identity_provider: aggregated Splunk search results, no original CloudTrail records
- aws_ecr_image_scanning: output of a defensive image scan, not an attack event

## 규칙을 고치기 전과 후

| 내 규칙 | 고치기 전 | 고친 후 |
|---|---|---|
| 규칙 수 | 11 | 13 |
| 내 규칙이 노리는 행위 (데이터셋 9개) | 7 | 9 |
| 노리지 않지만 이벤트 하나로 보이는 공격 (데이터셋 31개) | 0 | 0 |
| 여러 이벤트를 묶어야 보이는 공격 (데이터셋 14개) | 2 | 2 |
| 전체 (데이터셋 54개) | 9 | 11 |
| 정답이 아닌 이벤트에 울린 경보 | 5 | 5 |

- 새로 잡은 데이터셋: T1530/aws_s3_public_bucket, T1562.008/update_cloudtrail
- 더 이상 못 잡는 데이터셋: 없음
