output "lambda_function_name" {
  value = aws_lambda_function.vpc_monitor.function_name
}
output "log_group_name" {
  value = aws_cloudwatch_log_group.vpc_logs.name
}

output "dynamodb_table" {
  value = aws_dynamodb_table.alert_log.name
}

output "vpc_flow_log_id" {
  description = "the ID of the vpc flow log"
  value = aws_flow_log.vpc_flow_log.id
}

