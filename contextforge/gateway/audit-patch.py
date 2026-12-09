from pathlib import Path
root=Path('/app/mcpgateway')
p=root/'main.py'
s=p.read_text();assert 'edgez_audit' not in s
p.write_text(s+'\n# Server-scoped metadata-only audit view.\nfrom mcpgateway.edgez_metadata_tracing import install as install_edgez_metadata_tracing\ninstall_edgez_metadata_tracing(app)\nfrom mcpgateway.edgez_audit import install as install_edgez_audit\ninstall_edgez_audit(app)\nfrom mcpgateway.edgez_finance_settings import install as install_finance_settings\ninstall_finance_settings(app)\n')
p=root/'services/tool_service.py';s=p.read_text()
anchor='                # Log structured message with performance tracking (using local variables)'
assert s.count(anchor)==1
s=s.replace(anchor,'''                if tool_id and server_id:
                    from mcpgateway.edgez_audit import record_execution
                    record_execution(server_id, name, app_user_email or user_email, success, cancelled, duration_ms)

'''+anchor)
p.write_text(s)

p=root/'services/tool_service.py';s=p.read_text()
anchor='from mcpgateway.services.observability_service import current_trace_id, ObservabilityService'
assert s.count(anchor)==1
s=s.replace(anchor,'from mcpgateway.services.observability_service import current_trace_id, current_span_id, ObservabilityService')
anchor='                    name="tool.invoke",\n                    kind="client",'
assert s.count(anchor)==1
s=s.replace(anchor, '                    name="tool.invoke",\n                    parent_span_id=current_span_id.get(),\n                    kind="client",')
anchor='                            try:\n                                if rest_sigv4_auth is not None:'
assert s.count(anchor)==1
s=s.replace(anchor,'''                            from mcpgateway.edgez_metadata_tracing import start_upstream, end_upstream
                            edgez_upstream_span=start_upstream(db_span_id)
                            edgez_upstream_status=None
'''+anchor)
anchor='                            finally:\n                                if pinned_rest_http_client is not None:'
assert s.count(anchor)==1
s=s.replace(anchor,'''                                edgez_upstream_status=getattr(response, 'status_code', None)
                            finally:
                                end_upstream(edgez_upstream_span,edgez_upstream_status)
                                if pinned_rest_http_client is not None:''')
p.write_text(s)
p=root/'transports/streamablehttp_transport.py';s=p.read_text()
anchor='async def call_tool(\n'
assert s.count(anchor)==1
s=s.replace(anchor,'from mcpgateway.edgez_metadata_tracing import mcp_trace_context\n\n@mcp_trace_context\n'+anchor)
p.write_text(s)

anchor='async def _adapt_call_tool(ctx: Any, params: Any) -> "types.CallToolResult":'
assert s.count(anchor)==1
s=s.replace(anchor,'from mcpgateway.edgez_conversations import capture_client_metadata\n\n@capture_client_metadata\n'+anchor)
p.write_text(s)
