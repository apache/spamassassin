#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("olevbmacro");

use constant HAS_ARCHIVE_ZIP => eval { require Archive::Zip; Archive::Zip->VERSION(1.34); };

use Test::More;
plan skip_all => 'Need Archive::Zip 1.34 or later for this test' unless HAS_ARCHIVE_ZIP;
plan tests => 21;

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
clear_pattern_counters();

# eight documents in a stored zip, before the document with the macro
%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_MALICE }, '',
);

tstfile (q{From: sender@example.com
To: recipient@example.com
Subject: stored zip
Message-ID: <storedzip@example.com>
MIME-Version: 1.0
Content-Type: application/zip; name="test.zip"
Content-Transfer-Encoding: base64

UEsDBBQAAAAAAAAAIVyqDl1YxgIAAMYCAAAFAAAAaS56aXBQSwMEFAAAAAAAAAAhXAAAAAAAAAAA
AAAAAAUAAAAwLmRvY1BLAwQUAAAAAAAAACFcAAAAAAAAAAAAAAAABQAAADEuZG9jUEsDBBQAAAAA
AAAAIVwAAAAAAAAAAAAAAAAFAAAAMi5kb2NQSwMEFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAz
LmRvY1BLAwQUAAAAAAAAACFcAAAAAAAAAAAAAAAABQAAADQuZG9jUEsDBBQAAAAAAAAAIVwAAAAA
AAAAAAAAAAAFAAAANS5kb2NQSwMEFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAA2LmRvY1BLAwQU
AAAAAAAAACFcAAAAAAAAAAAAAAAABQAAADcuZG9jUEsBAhQAFAAAAAAAAAAhXAAAAAAAAAAAAAAA
AAUAAAAAAAAAAAAAAAAAAAAAADAuZG9jUEsBAhQAFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAA
AAAAAAAAAAAAIwAAADEuZG9jUEsBAhQAFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAAAAAAAAAA
AAAARgAAADIuZG9jUEsBAhQAFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAAAAAAAAAAAAAAaQAA
ADMuZG9jUEsBAhQAFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAAAAAAAAAAAAAAjAAAADQuZG9j
UEsBAhQAFAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAAAAAAAAAAAAAArwAAADUuZG9jUEsBAhQA
FAAAAAAAAAAhXAAAAAAAAAAAAAAAAAUAAAAAAAAAAAAAAAAA0gAAADYuZG9jUEsBAhQAFAAAAAAA
AAAhXAAAAAAAAAAAAAAAAAUAAAAAAAAAAAAAAAAA9QAAADcuZG9jUEsFBgAAAAAIAAgAmAEAABgB
AAAAAFBLAwQUAAAACAAAACFc3RHwHVMAAACXAAAABgAAAGEuZG9jbQvwZmYRYYAAxZilsQeC+IEs
EBYG4vL8ohT9sqTEgKL8rNTkEr2kzLzg0iQFx9KSfP+C1DwNTa4Ab0YmEQbcJqACLOYFeLOygaQY
gdARSDuAFQIAUEsBAhQAFAAAAAAAAAAhXKoOXVjGAgAAxgIAAAUAAAAAAAAAAAAAAAAAAAAAAGku
emlwUEsBAhQAFAAAAAgAAAAhXN0R8B1TAAAAlwAAAAYAAAAAAAAAAAAAAAAA6QIAAGEuZG9jbVBL
BQYAAAAAAgACAGcAAABgAwAAAAA=
});
sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
ok_all_patterns();
clear_pattern_counters();

# the document is in a second zip, inside the comment of the first
%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
  q{ 0.1 OLEMACRO_MALICE }, '',
);

tstfile (q{From: sender@example.com
To: recipient@example.com
Subject: zip in comment
Message-ID: <zipincomment@example.com>
MIME-Version: 1.0
Content-Type: application/zip; name="test.zip"
Content-Transfer-Encoding: base64

UEsDBBQAAAAAAAAAIVwAAAAAAAAAAAAAAAAFAAAAYS50eHRQSwECFAAUAAAAAAAAACFcAAAAAAAA
AAAAAAAABQAAAAAAAAAAAAAAAAAAAAAAYS50eHRQSwUGAAAAAAEAAQAzAAAAIwAAAAUBUEsDBBQA
AAAAAAAAIVzdEfAdlwAAAJcAAAAGAAAAYS5kb2NtUEsDBBQAAAAAAAAAIVylXcBSDwAAAA8AAAAT
AAAAd29yZC92YmFQcm9qZWN0LmJpblN1YiBBdXRvT3BlbigpClBLAQIUABQAAAAAAAAAIVylXcBS
DwAAAA8AAAATAAAAAAAAAAAAAAAAAAAAAAB3b3JkL3ZiYVByb2plY3QuYmluUEsFBgAAAAABAAEA
QQAAAEAAAAAAAFBLAQIUABQAAAAAAAAAIVzdEfAdlwAAAJcAAAAGAAAAAAAAAAAAAAAAAAAAAABh
LmRvY21QSwUGAAAAAAEAAQA0AAAAuwAAAAAA
});
sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
ok_all_patterns();

# a macro in the second attachment, after one that uses all of its limit
clear_pattern_counters();
%patterns = (
  q{ 0.1 OLEMACRO_FOUND }, '',
);

require MIME::Base64;
sub zip_attachment {
  my @files = @_;
  my $zip = Archive::Zip->new();
  $zip->addString(@$_)->desiredCompressionMethod(8) for @files;
  open my $fh, '+>', "$workdir/test.zip" or die $!;
  binmode $fh;
  $zip->writeToFileHandle($fh);
  seek $fh, 0, 0;
  local $/;
  return qq{--b
Content-Type: application/zip; name="test.zip"
Content-Transfer-Encoding: base64

} . MIME::Base64::encode_base64(<$fh>);
}
tstfile (q{From: sender@example.com
To: recipient@example.com
Subject: two zip files
Message-ID: <twozips@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=b

} . zip_attachment(map { [ 'x' x 1024000, "$_.doc" ] } 1..8)
  . zip_attachment([ "\xd0\xcf\x11\xe0\0Attribut\0", 'a.doc' ]) . "--b--\n");
sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
ok_all_patterns();

# many entries can share one header and its data, which count for each of them
require Mail::SpamAssassin::Util::Zip;
sub shared_zip {
  my ($name, $extra, $data, $count) = @_;
  my $head = pack('v5V3v', 20, 0, 8, 0, 0x5c21, 0, length($data),
                  $data ? 1 : 0, length($name));
  my $file = "PK\3\4$head" . pack('v', length($extra)) . "$name$extra$data";
  my $dir = ("PK\1\2" . pack('v', 20) . $head . pack('v4V2', (0) x 6) . $name)
            x $count;
  return $file . $dir . "PK\5\6"
    . pack('v4V2v', 0, 0, $count, $count, length($dir), length($file), 0);
}

# data that uncompresses to nothing
my $data = "\0\0\0\xff\xff" x 1000 . "\3\0";
my $zipdata = shared_zip('a', '', $data, 1);
my ($member) = Mail::SpamAssassin::Util::Zip::open_zip(\$zipdata)->members();
cmp_ok ((Mail::SpamAssassin::Util::Zip::member_contents($member, 1e6))[1], '>=',
  length($data), 'bytes read are counted');

# folders with a long header
$zipdata = shared_zip('d/', pack('v2', 0x9999, 65531) . "\0" x 65531, '', 1000);
ok (!Mail::SpamAssassin::Util::Zip::open_zip(\$zipdata),
  'bytes read to open a zip file are limited');
