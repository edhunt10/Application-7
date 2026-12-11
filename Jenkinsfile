pipeline {
    agent {
        node {
            label ''
            customWorkspace '/home/uwe/Application7'
        }
    }

    stages {

        stage('Prepare') {
            steps {
                sh '''
                    rm -rf ci-reports
                    mkdir -p ci-reports
                    docker version --format 'Docker client {{.Client.Version}} / server {{.Server.Version}}'
                '''
            }
        }

        stage('Secrets hygiene') {
            steps {
                echo 'Checking no secrets are tracked by git and no keys are hardcoded in the code...'
                sh '''
                    TRACKED=$(git -c safe.directory='*' ls-files secrets '*.key' '*.pem' 2>/dev/null || true)
                    if [ -n "$TRACKED" ]; then echo "FAIL: secret files tracked by git: $TRACKED"; exit 1; fi
                    if grep -nE "vault-master-2024|MASTER_KEY *=|PlaceholderPassw0rd" flask_app.py; then
                        echo "FAIL: hardcoded secret found in flask_app.py"; exit 1
                    fi
                    echo "PASS: no tracked secret files, no hardcoded keys"
                '''
            }
        }

        stage('SAST - Bandit') {
            steps {
                echo 'Static analysis of the Python code (fails on any finding)...'
                sh '''
                    docker run --rm -v "$WORKSPACE":/src -w /src python:3.13-alpine sh -c \
                      'pip install -q --root-user-action=ignore bandit && bandit -f txt -o ci-reports/bandit.txt flask_app.py; rc=$?; cat ci-reports/bandit.txt; exit $rc'
                '''
            }
        }

        stage('Tests - pytest') {
            steps {
                echo 'Functional + security regression tests with THROWAWAY secrets (real secrets never used in CI)...'
                sh '''
                    docker run --rm --tmpfs /run/secrets \
                      -e LOG_FILE=/tmp/ci_audit.log -e PYTHONDONTWRITEBYTECODE=1 \
                      -v "$WORKSPACE":/src -w /src python:3.13-alpine sh -c \
                      'pip install -q --root-user-action=ignore -r requirements.txt pytest && pytest -v -p no:cacheprovider tests --junitxml=ci-reports/pytest.xml'
                '''
            }
        }

        stage('Build images') {
            steps {
                sh '''
                    docker build --pull -t application7-flask:latest -t application7-flask:ci-$BUILD_NUMBER -f flask_dockerfile .
                    docker build --pull -t application7-nginx:latest -t application7-nginx:ci-$BUILD_NUMBER -f nginx_dockerfile .
                '''
            }
        }

        stage('SCA - Grype') {
            steps {
                echo 'Scanning both images for known CVEs (build fails on any Critical)...'
                sh '''#!/bin/bash
                    set -uo pipefail
                    RC=0
                    for SVC in flask nginx; do
                        docker run --rm -v /var/run/docker.sock:/var/run/docker.sock anchore/grype:latest \
                          application7-$SVC:latest --fail-on critical | tee ci-reports/grype-$SVC.txt || RC=1
                    done
                    exit $RC
                '''
            }
        }

        stage('Deploy') {
            steps {
                echo 'Deploying the hardened stack (only reached if every gate above passed)...'
                sh 'docker-compose -p application7 up -d --no-build --force-recreate'
            }
        }

        stage('Smoke test') {
            steps {
                sh '''
                    STATUS=""
                    for i in $(seq 1 30); do
                        STATUS=$(docker inspect -f '{{.State.Health.Status}}' application7-flask-1 2>/dev/null || true)
                        [ "$STATUS" = "healthy" ] && break
                        sleep 2
                    done
                    if [ "$STATUS" != "healthy" ]; then
                        echo "FAIL: Flask not healthy"; docker logs --tail 30 application7-flask-1; exit 1
                    fi
                    CURL="docker run --rm --network host curlimages/curl:latest"
                    $CURL -skf https://localhost/healthz && echo " <- HTTPS health OK"
                    CODE=$($CURL -s -o /dev/null -w '%{http_code}' http://localhost/)
                    [ "$CODE" = "301" ] && echo "PASS: HTTP redirects to HTTPS ($CODE)" || { echo "FAIL: HTTP returned $CODE"; exit 1; }
                '''
            }
        }

        stage('DAST - ZAP baseline') {
            steps {
                echo 'Passive DAST scan of the deployed site (report archived; warnings reviewed manually)...'
                sh '''
                    chown 1000:1000 ci-reports
                    docker run --rm --network host -v "$WORKSPACE/ci-reports":/zap/wrk:rw \
                      ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t https://localhost -r zap-baseline.html -I
                '''
            }
        }
    }

    post {
        always {
            archiveArtifacts artifacts: 'ci-reports/', allowEmptyArchive: true
        }
        success { echo 'All security gates passed - hardened vault deployed.' }
        failure { echo 'Pipeline stopped at a failed gate - nothing after that stage was deployed.' }
    }
}
