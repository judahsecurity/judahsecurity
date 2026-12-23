#!/bin/bash
# nuclei and httpx (ProjectDiscovery) inside a job. Installed under both names.
# Neither reads the proxy variables, and nothing else leads out of the sandbox.
# Results that need an address of their own (interactsh) or a raw connection
# cannot work here, so those parts are off.
name=$(basename "$0")
real=/opt/projectdiscovery/$name
case "${1:-}" in
  --version) cat "/opt/projectdiscovery/$name.version"; exit ;;
  -h | -help | --help) exec "$real" -h ;;
esac
# Stay clear of the job's memory limit (JOB_MEMORY in runner.py).
export GOMAXPROCS=2 GOMEMLIMIT=500MiB
if [ "$name" = httpx ]; then
  # A URL is asked for as given, a bare host over both http and https. The
  # proxy answers 502 where nothing listens, which httpx would report as a
  # site; a target's own 502 is left out with it.
  exec "$real" -proxy "$PROBE_PROXY" -duc -nc -threads 10 -nf -nfs -fc 502 "$@"
fi
picked=
for arg in "$@"; do
  case "$arg" in
    -t | -templates | --templates | -id | -template-id | --template-id | -tags | --tags | \
    -t=* | -templates=* | -id=* | -template-id=* | -tags=* | -tl | -validate) picked=1 ;;
  esac
done
if [ -z "$picked" ]; then
  echo "nuclei: choose templates with -id, -tags or -t (such as -tags apache,misconfig or" \
       "-id CVE-2021-41773). All of them are more requests than one job may send." >&2
  exit 2
fi
export NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates
exec "$real" -proxy "$PROBE_PROXY" -duc -ni -nc -pt http \
  -etags dos,intrusive,bruteforce,fuzz -rl 20 -c 10 -bs 5 -retries 0 -timeout 10 "$@"
