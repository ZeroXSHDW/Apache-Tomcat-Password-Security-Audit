# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Use `mktemp` with `600` permissions for temporary XML files in
  `UpdateTomcatUserUnix.sh` instead of predictable `${file}.tmp` / `${file}.new`
  names, closing a local information-disclosure / race window (review finding:
  *Insecure Temporary File Handling*).