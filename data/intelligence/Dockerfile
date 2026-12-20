FROM alpine:3.22
RUN apk add --no-cache python3 poppler-utils ca-certificates && install -d /work /app
WORKDIR /app
COPY monitor.py sources.json community_monitor.py community_extract.py community-sources.json review.py cluster.py dashboard.py ai_review.py /app/
ENTRYPOINT ["python3", "/app/monitor.py", "--work", "/work"]
CMD ["--interval-minutes", "1440"]
