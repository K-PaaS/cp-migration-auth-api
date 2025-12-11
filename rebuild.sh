#!/bin/sh
sudo podman image rm harbor.115.68.198.100.nip.io/cp-portal-repository/cp-vault-api
sudo podman build -t harbor.115.68.198.100.nip.io/cp-portal-repository/cp-vault-api:latest .
sudo podman push harbor.115.68.198.100.nip.io/cp-portal-repository/cp-vault-api:latest

