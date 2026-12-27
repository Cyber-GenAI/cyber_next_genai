# Shuffle app SDK with reachable package mirrors (Alpine + PyPI).
# Activate on a new host, or after frikky/shuffle:app_sdk is pulled again:
#   docker pull frikky/shuffle:app_sdk
#   docker tag frikky/shuffle:app_sdk frikky/shuffle:app_sdk-upstream
#   docker build -t frikky/shuffle:app_sdk deploy/soar/shuffle/app-sdk
FROM frikky/shuffle:app_sdk-upstream
RUN sed -i 's#https://dl-cdn.alpinelinux.org/alpine#https://mirror.arvancloud.ir/alpine#g' /etc/apk/repositories
ENV PIP_INDEX_URL=https://archive.ito.gov.ir/mirror2/python/simple/
