FROM python@sha256:f1b121a95d6295f7291a0fda8280f747efd657bd055e7c1f156936ed2dc5a112
RUN apt-get update && apt-get install -y --no-install-recommends nmap testssl.sh openssl procps && apt-get clean
ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /lab
COPY mreza/ mreza/
COPY lokalno.py .
ENTRYPOINT ["python3","lokalno.py"]
