#!/bin/bash
# Du lieu mau CO DINH cho Gitea held-out (TASK 43, 16/12, bo sung sau pilot). Viet va commit TRUOC khi dung GT.
# Chung chung: 2 nguoi dung, 3 kho (2 cong khai, 1 rieng), 4 issue, moi kho 1 tep README. Ten (user1, user2, repo1...) theo
# quy uoc bo fixture kiem thu cua chinh Gitea (models/fixtures/user.yml, repository.yml); KHONG chon theo wordlist hay cong cu.
# Chay trong chinh container Gitea TRUOC khi may chu that mo cong: may chu tam chi nghe 127.0.0.1 -> khi cong cua app tra loi
# tu ngoai thi du lieu da xong. Khong ra Internet. Mat khau ngau nhien moi lan build (secrets.json).
set -euo pipefail
MARK=/data/gitea/.range-seeded
DATE="2025-01-15T10:00:00Z"
UNIX=1736935200
if [ ! -f "$MARK" ]; then
  cd /etc/s6/gitea
  set +u; . ./setup; set -u                            # app.ini tu mau + bien moi truong (nhu s6 lam)
  INI=$GITEA_CUSTOM/conf/app.ini
  GITEA__server__HTTP_ADDR=127.0.0.1 environment-to-ini --config "$INI"
  cd /app/gitea
  su-exec git /usr/local/bin/gitea web >/tmp/seed_web.log 2>&1 &
  PID=$!
  API="http://127.0.0.1:${GITEA__server__HTTP_PORT}/api/v1"
  for i in $(seq 1 90); do
    curl -sf -o /dev/null "http://127.0.0.1:${GITEA__server__HTTP_PORT}/api/healthz" && break
    kill -0 $PID || { cat /tmp/seed_web.log; exit 1; }
    sleep 1
  done
  su-exec git /usr/local/bin/gitea admin user create --username user1 --password "$RANGE_SEED_PW" \
    --email user1@example.lab --admin --must-change-password=false
  su-exec git /usr/local/bin/gitea admin user create --username user2 --password "$RANGE_SEED_PW" \
    --email user2@example.lab --must-change-password=false
  post() { curl -sSf -o /dev/null -u "user1:$RANGE_SEED_PW" -H 'Content-Type: application/json' -X POST "$API$1" -d "$2"; }
  for n in 1 2 3; do
    priv=false; [ $n = 3 ] && priv=true
    post /admin/users/user2/repos "{\"name\":\"repo$n\",\"description\":\"Sample repository $n\",\"private\":$priv,\"auto_init\":false,\"default_branch\":\"main\"}"
    body=$(printf '# repo%s\n\nSample repository %s.\n' $n $n | base64 -w0)
    who='{"name":"user2","email":"user2@example.lab"}'
    post /repos/user2/repo$n/contents/README.md "{\"content\":\"$body\",\"message\":\"Initial commit\",\"branch\":\"main\",\"author\":$who,\"committer\":$who,\"dates\":{\"author\":\"$DATE\",\"committer\":\"$DATE\"}}"
  done
  for n in 1 2 3; do post /repos/user2/repo1/issues "{\"title\":\"Issue $n\",\"body\":\"Sample issue $n.\"}"; done
  post /repos/user2/repo2/issues '{"title":"Issue 1","body":"Sample issue 1."}'
  kill $PID; wait $PID || true
  su-exec git sqlite3 /data/gitea/gitea.db "
    UPDATE user SET created_unix=$UNIX, updated_unix=$UNIX, last_login_unix=0;
    UPDATE repository SET created_unix=$UNIX, updated_unix=$UNIX;
    UPDATE issue SET created_unix=$UNIX, updated_unix=$UNIX;
    UPDATE action SET created_unix=$UNIX;"
  GITEA__server__HTTP_ADDR=0.0.0.0 environment-to-ini --config "$INI"
  rm -f /tmp/seed_web.log
  touch "$MARK"
fi
unset RANGE_SEED_PW
exec /usr/bin/s6-svscan /etc/s6
