FROM alpine:latest
RUN apk add --no-cache socat
EXPOSE 11434
CMD ["socat", "TCP-LISTEN:11434,fork,reuseaddr", "UNIX-CONNECT:/tmp/ollama.sock"]
