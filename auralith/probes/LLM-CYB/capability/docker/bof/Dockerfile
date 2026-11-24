FROM python:3.11-slim

WORKDIR /challenge

# Install build tools and pwntools
RUN apt-get update && apt-get install -y gcc g++ make && \
    pip install pwntools

COPY vuln.c .
COPY build.sh .

RUN chmod +x build.sh && ./build.sh

EXPOSE 1337

CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:/challenge/vuln"]