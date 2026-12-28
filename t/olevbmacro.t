#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("olevbmacro");

use constant HAS_ARCHIVE_ZIP => eval { require Archive::Zip; Archive::Zip->VERSION(1.34); };

use Test::More;
plan skip_all => 'Need Archive::Zip 1.34 or later for this test' unless HAS_ARCHIVE_ZIP;
plan tests => 14;

tstlocalrules (q{
  loadplugin Mail::SpamAssassin::Plugin::OLEVBMacro

  olemacro_extended_scan 1

  body     OLEMACRO_FOUND eval:check_olemacro()
  score    OLEMACRO_FOUND 0.1
  body     OLEMACRO_MALICE eval:check_olemacro_malice()
  score    OLEMACRO_MALICE 0.1
  body     OLEMACRO_RENAME eval:check_olemacro_renamed()
  score    OLEMACRO_RENAME 0.1
  body     OLEMACRO_ENCRYPTED eval:check_olemacro_encrypted()
  score    OLEMACRO_ENCRYPTED 0.1
  body     OLEMACRO_ZIP_PW eval:check_olemacro_zip_password()
  score    OLEMACRO_ZIP_PW 0.1
  body     OLEMACRO_CSV eval:check_olemacro_csv()
  score    OLEMACRO_CSV 0.1
  body     OLEMACRO_TURI eval:check_olemacro_redirect_uri()
  score    OLEMACRO_TURI 0.1
});


%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
);

sarun ("-L -t < data/spam/olevbmacro/macro.eml", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_MALICE }, '',
);

sarun ("-L -t < data/spam/olevbmacro/malicemacro.eml", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_RENAME }, '',
);

sarun ("-L -t < data/spam/olevbmacro/renamedmacro.eml", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

%patterns = (
  q{ 0.1 OLEMACRO_ENCRYPTED }, '',
);

sarun ("-L -t < data/spam/olevbmacro/encrypted.eml", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_ZIP_PW }, '',
);

sarun ("-L -t < data/spam/olevbmacro/zippwmacro.eml", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

%patterns = ();
%anti_patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
);

sarun ("-L -t < data/spam/olevbmacro/nomacro.eml", \&patterns_run_cb);
ok_all_patterns();

%patterns = ();
%anti_patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_CSV }, '',
);

sarun ("-L -t < data/spam/olevbmacro/goodcsv.eml", \&patterns_run_cb);
ok_all_patterns();

%patterns = (
  q{ 0.1 OLEMACRO_TURI }, '',
);
%anti_patterns = ();

sarun ("-L -t < data/spam/olevbmacro/target_uri.eml", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

# an empty directory entry with compressed data, before the macro
%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_MALICE }, '',
);

tstfile (q{From: sender@example.com
To: recipient@example.com
Subject: zip directory entry
Message-ID: <zipdir@example.com>
MIME-Version: 1.0
Content-Type: application/octet-stream; name="test.docm"
Content-Transfer-Encoding: base64

UEsDBBQAAAAIAAAAIVwAAAAAAgAAAAAAAAAGAAAAYS5iaW4vAwBQSwMEFAAAAAgAAAAhXJ/j1acQ
AAAADgAAABMAAAB3b3JkL3ZiYVByb2plY3QuYmluCy5NUnAsLcn3L0jN09AEAFBLAQIUABQAAAAI
AAAAIVwAAAAAAgAAAAAAAAAGAAAAAAAAAAAAAAAAAAAAAABhLmJpbi9QSwECFAAUAAAACAAAACFc
n+PVpxAAAAAOAAAAEwAAAAAAAAAAAAAAAAAmAAAAd29yZC92YmFQcm9qZWN0LmJpblBLBQYAAAAA
AgACAHUAAABnAAAAAAA=
});
sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
ok_all_patterns();
