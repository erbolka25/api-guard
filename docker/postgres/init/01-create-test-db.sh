#!/bin/sh
# Creates a separate database for the test suite so tests never touch the dev DB.
# Runs ONCE, only when the data volume is first initialised.
# To re-run it: `docker compose down -v` (destroys dev data) and `docker compose up -d`.
set -eu

# The DB name is passed as a psql variable and expanded with :"name", which makes psql
# quote it as an SQL identifier. No string-built SQL, even in setup scripts.
echo 'CREATE DATABASE :"test_db";' | psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v test_db="$POSTGRES_TEST_DB"
