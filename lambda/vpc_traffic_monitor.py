import json
import gzip
import base64
import os
import urllib.request
import urllib.error
import boto3
from datetime import datetime

# Initialize AWS clients
ssm = boto3.client('ssm')
s3 = boto3.client('s3')
wafv2_client = boto3.client('wafv2')
dynamodb = boto3.resource('dynamodb')

# --- Configuration (from Environment Variables and SSM) ---
def get_config():
    """Retrieves configuration values from environment variables and SSM."""
    config = {}
    try:
        # AbuseIPDB API Key from SSM Parameter Store
        response = ssm.get_parameter(Name='abuseipdb_api_key', WithDecryption=True)
        config['ABUSE_IPDB_API_KEY'] = response['Parameter']['Value']
    except Exception as e:
        print(f"Error retrieving AbuseIPDB API key from SSM: {e}")
        raise

    # Environment variables
    config['THRESHOLD_SCORE'] = int(os.environ.get('ABUSE_SCORE_THRESHOLD', 50))
    config['LOG_TO_S3'] = os.environ.get('LOG_TO_S3', 'false').lower() == 'true'
    config['LOG_BUCKET_NAME'] = os.environ.get('LOG_BUCKET_NAME')
    config['ALLOWLIST'] = set(os.environ.get("IP_ALLOWLIST", "").split(","))
    config['DENYLIST'] = set(os.environ.get("IP_DENYLIST", "").split(","))
    config['WAF_IP_SET_NAME'] = os.environ.get("WAF_IP_SET_NAME")
    config['WAF_IP_SET_ID'] = os.environ.get("WAF_IP_SET_ID")
    config['WAF_IP_SET_LOCK_TOKEN'] = os.environ.get("WAF_IP_SET_LOCK_TOKEN") # This will be updated dynamically

    return config

CONFIG = get_config()

# Constants
DYNAMODB_TABLE_NAME = "vpc_monitor_alerts"

def lambda_handler(event, context):
    compressed_payload = base64.b64decode(event['awslogs']['data'])
    uncompressed_payload = gzip.decompress(compressed_payload)
    payload = json.loads(uncompressed_payload)

    for log_event in payload['logEvents']:
        message = log_event['message']
        fields = message.split(' ')

        if len(fields) < 14 or fields[3] == '-' or fields[4] == '-':
            continue

        src_addr = fields[3]
        dst_port = fields[7]
        action = fields[13].upper()

        if action != 'ACCEPT':
            continue

        if src_addr in CONFIG[ALLOWLIST]:
            print(f"Skipping allowlisted IP: {src_addr}")
            continue

        if src_addr in CONFIG[DENYLIST]:
            print(f"Flagging denylisted IP: {src_addr}")
            abuse_score = 999
        else:
            abuse_score = check_ip_reputation(src_addr)

        if abuse_score and abuse_score >= CONFIG[THRESHOLD_SCORE]:
            print(f"Malicious IP detecte: {src_addr} with score {abuse_score}. Taking action")
            log_to_s3(src_addr, dst_port, abuse_score, message, context)
            log_to_dynamodb(src_addr, dst_port, abuse_score, message, context)

    return {'statusCode': 200, 'body': 'Processed'}

def check_ip_reputation(ip):
    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"
    headers = {
        'Key': CONFIG[ABUSE_IPDB_API_KEY],
        'Accept': 'application/json'
    }

    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req) as response:
            data = json.loads(response.read())
            return data['data']['abuseConfidenceScore']
    except Exception as e:
        print(f"Error checking IP reputation: {e}")
        return None

def log_to_s3(ip, port, score, raw_message, context):
    if not CONFIG[LOG_TO_S3] or not CONFIG[LOG_BUCKET_NAME]:
        return

    timestamp = datetime.utcnow().strftime('%Y-%m-%dT%H-%M-%S')
    object_key = f"alerts/{timestamp}_{ip}_{context.aws_request_id}.json"

    log_entry = {
        "timestamp": timestamp,
        "ip": ip,
        "port": port,
        "abuse_score": score,
        "flow_log": raw_message,
        "request_id": context.aws_request_id
    }

    try:
        s3.put_object(
            Bucket=CONFIG[LOG_BUCKET_NAME],
            Key=object_key,
            Body=json.dumps(log_entry),
            ContentType='application/json'
        )
        print(f"Logged alert to S3: {object_key}")
    except Exception as e:
        print(f"Failed to write to S3: {e}")

def log_to_dynamodb(ip, port, score, raw_message, context):
    table = dynamodb.Table(DYNAMODB_TABLE_NAME)
    try:
        table.put_item(
            Item={
                "ip": ip,
                "timestamp": datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S.%fZ'),
                "port": port,
                "abuse_score": score,
                "flow_log": raw_message,
                "request_id": context.aws_request_id
            }
        )
        print(f"Logged alert to DynamoDB: {ip} with score {abuse_score}")
    except Exception as e:
        print(f"Failed to log to DynamoDB {ip}: {e}")

# --- Updating WAF IP Set ---
def update_waf_ip_set(ip_address, action):
    """Adds or removes an IP from the WAF IP set."""
    if not CONFIG['WAF_IP_SET_NAME'] or not CONFIG['WAF_IP_SET_ID']:
        print("WAF IP Set configuration missing. Cannot update WAF.")
        return

    try:
        # Get current lock token
        response = wafv2.get_ip_set(
            Name=CONFIG['WAF_IP_SET_NAME'],
            Scope='REGIONAL',
            Id=CONFIG['WAF_IP_SET_ID']
        )
        current_lock_token = response['LockToken']

        updates = []
        if action == "ADD":
            updates.append({
                'Action': 'INSERT',
                'IPSetDescriptor': {
                    'Type': 'IPV4',
                    'Value': ip_address
                }
            })
            print(f"Adding IP {ip_address} to WAF IP Set.")
        elif action == "REMOVE":
            updates.append({
                'Action': 'DELETE',
                'IPSetDescriptor': {
                    'Type': 'IPV4',
                    'Value': ip_address
                }
            })
            print(f"Removing IP {ip_address} from WAF IP Set.")
        else:
            print(f"Invalid action for WAF IP Set: {action}")
            return

        wafv2.update_ip_set(
            Name=CONFIG['WAF_IP_SET_NAME'],
            Scope='REGIONAL',
            Id=CONFIG['WAF_IP_SET_ID'],
            Addresses=[ip_address], # Only include the IP we are changing
            LockToken=current_lock_token
        )
        print(f"WAF IP Set updated successfully for {ip_address}.")

    except wafv2.exceptions.WAFLimitsExceededException:
        print("WAF IP Set limit exceeded. Cannot add more IPs.")
    except wafv2.exceptions.WAFOptimisticLockException:
        print("WAF IP Set update failed due to optimistic lock (concurrent modification). Retrying...")
        # A more robust solution would implement retry logic with exponential backoff
    except Exception as e:
        print(f"Error updating WAF IP Set for {ip_address}: {e}")
