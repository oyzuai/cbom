#!/usr/bin/env bash
# Builds the packages and apps in PHP, Ruby, Perl and Lua, and nothing else:
# scripts.sh <folder for the artifacts>. It needs php, ruby, tar and python3.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "$1" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export SOURCE_DATE_EPOCH=1767225600
packed() { # folder, file
  tar --sort=name --mtime=2026-01-01 --owner=0 --group=0 -czf "$out/$2" -C "$work" "$1"
}
zipped() { python3 -I "$here/archive.py" "$work/$1" "$out/$2"; }

for project in planted clean; do
  mkdir -p "$work/php-$project/example-$project-1a2b3c4/src"
  cp "$here/src/php/$project"/*.php "$work/php-$project/example-$project-1a2b3c4/src"
done
cp "$here/src/php/planted/composer.json" "$work"/php-planted/*/
zipped php-planted php-composer.zip
zipped php-clean php-clean.zip
for form in "" gz; do
  file=planted${form:+-$form}.phar
  php -d phar.readonly=0 "$here/src/php/phar.php" "$work"/php-planted/* "$out/$file" $form
done
mkdir -p "$work/php-app/vendor/acme/sign"
cp -r "$here/src/php/app/." "$work"/php-planted/*/src "$work/php-app"
cp "$here/src/php/library"/* "$work/php-app/vendor/acme/sign"
packed php-app php-app.tar.gz

gem_of() { # folder with a gemspec, file
  (cd "$1" && gem build -q ./*.gemspec -o "$out/$2" > /dev/null 2>&1)
}
mkdir -p "$work"/ruby-{planted,clean}/lib
cp "$here/src/ruby/planted/planted.rb" "$work/ruby-planted/lib"
cp "$here/src/ruby/planted/planted.gemspec" "$work/ruby-planted"
cp "$here/src/ruby/clean/clean.rb" "$work/ruby-clean/lib"
sed 's/planted/clean/; s/encryption/nothing/; /bcrypt/d' "$here/src/ruby/planted/planted.gemspec" \
  | sed 's/planted/clean/' > "$work/ruby-clean/clean.gemspec"
gem_of "$work/ruby-planted" planted-1.0.0.gem
gem_of "$work/ruby-clean" clean-1.0.0.gem
mkdir -p "$work"/ruby-app/{lib,vendor/bundle/ruby/3.4.0/gems/acme-sign-1.0.0/lib}
cp -r "$here/src/ruby/app/." "$work/ruby-app"
cp "$here/src/ruby/planted/planted.rb" "$work/ruby-app/lib"
cp "$here/src/ruby/library/sign.rb" "$work"/ruby-app/vendor/bundle/ruby/3.4.0/gems/*/lib
packed ruby-app ruby-app.tar.gz

mkdir -p "$work"/{Example-Planted-1.0.0,Clean-1.0.0}/lib/Example
cp "$here/src/perl/planted"/{META.json,Makefile.PL} "$work/Example-Planted-1.0.0"
cp "$here/src/perl/planted/Planted.pm" "$work/Example-Planted-1.0.0/lib/Example"
cp "$here/src/perl/clean/Clean.pm" "$work/Clean-1.0.0/lib"
packed Example-Planted-1.0.0 Example-Planted-1.0.0.tar.gz
packed Clean-1.0.0 perl-clean.tar.gz

mkdir -p "$work/rock/planted" "$work/rock-clean"
cp "$here"/src/lua/planted/*.rockspec "$work/rock"
cp "$here/src/lua/planted/planted.lua" "$work/rock/planted"
cp "$here/src/lua/clean/clean.lua" "$work/rock-clean"
zipped rock planted-1.0.0-1.src.rock
zipped rock-clean lua-clean.rock

# These are also read as they were written. Their tests are left out.
mkdir -p "$work/joined-php"
cp -r "$here/src/joined/php"/{composer.json,src} "$work/joined-php"
zipped joined-php php-joined.zip
gem_of "$here/src/joined/ruby" ruby-joined.gem
