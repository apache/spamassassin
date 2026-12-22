#!/usr/bin/perl -T

###
### UTF-8 CONTENT, edit with UTF-8 locale/editor
###

use lib '.'; use lib 't';
use SATest; sa_t_init("utf8");
use Test::More tests => 21;

# ---------------------------------------------------------------------------

%patterns = (
  q{ X-Spam-Status: Yes, score=}, 'status',
  q{ X-Spam-Flag: YES}, 'flag',
  q{ X-Spam-Level: ****}, 'stars',
);
%anti_patterns = ();

ok (sarun ("-L -t < data/spam/009", \&patterns_run_cb));
ok_all_patterns();

# ---------------------------------------------------------------------------

my $rules = '
  body FOO1 /金融機/
  body FOO2 /金融(?:xyz|機)/
  body FOO3 /\xe9\x87\x91\xe8\x9e\x8d\xe6\xa9\x9f/
  body FOO4 /.\x87(?:\x91|\x00)[\xe8\x00]\x9e\x8d\xe6\xa9\x9f/
';

%patterns = (
  q{ 1.0 FOO1 }, '',
  q{ 1.0 FOO2 }, '',
  q{ 1.0 FOO3 }, '',
  q{ 1.0 FOO4 }, '',
);
%anti_patterns = ();

# normalize_charset 1
tstprefs("
  $rules
  normalize_charset 1
");
ok (sarun ("-L -t < data/spam/unicode1", \&patterns_run_cb));
ok_all_patterns();

# normalize_charset 0
tstprefs("
  $rules
  normalize_charset 0
");
ok (sarun ("-L -t < data/spam/unicode1", \&patterns_run_cb));
ok_all_patterns();

### Bug 8129

$rules = '
  header SUBJ_TEST Subject =~ /外贸客户开发/
  body   BODY_TEST /外贸客户开发/
';

%patterns = (
    q{ 1.0 SUBJ_TEST }, '',
    q{ 1.0 BODY_TEST }, '',
);

# normalize_charset 1
tstprefs("
  $rules
  normalize_charset 1
");
ok (sarun ("-L -t < data/spam/unicode2", \&patterns_run_cb));
ok_all_patterns();

# normalize_charset 0
tstprefs("
  $rules
  normalize_charset 0
");
ok (sarun ("-L -t < data/spam/unicode2", \&patterns_run_cb));
ok_all_patterns();

### Bug 8643

# text that a plugin or handler sets in bytes, after a part in characters
my $sa = create_saobj({ dont_copy_prefs => 1 });
$sa->init(0);
my $mail = $sa->parse(join("\n", 'MIME-Version: 1.0',
  'Content-Type: multipart/mixed; boundary="b"', '',
  '--b', 'Content-Type: text/plain; charset=utf-8', '', '外贸',
  '--b', 'Content-Type: image/png', '', 'x', '--b--', ''), 1);
($mail->find_parts(qr/^image/))[0]->set_rendered('客户', 'image/png');
like (join('', @{$mail->get_rendered_body_text_array()}), qr/外贸\s+客户/, 'bytes and characters');
$mail->finish;
$sa->finish;
