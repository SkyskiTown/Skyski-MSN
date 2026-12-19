FROM python:3.12-slim
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY identity_book.py client_config.py client_runtime.py connection_manager.py crosstalk.py crosstalk_preflight.py email_adapter.py management_web.py local_http.py msn_client.py msnp_connect.py msnp_dispatch.py msnp_login.py msnp_roster.py msnp_session.py msnp_transport.py msnp_wire.py outbound_policy.py outbox.py passport_twn.py service_profile.py telegram_bot.py telegram_bridge.py unified_host.py msn_console.py ./
COPY web/ ./web/
USER 10001:10001
STOPSIGNAL SIGTERM
ENTRYPOINT ["python","management_web.py"]
CMD ["--config","/config/config.json","--state-dir","/data"]
