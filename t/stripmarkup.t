#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("stripmarkup");
use Test::More tests => 5;
use File::Copy;
use File::Compare qw(compare_text);

# ---------------------------------------------------------------------------

%patterns = (
  qr/^Content-Type: text\/html$/m, 'contenttype',
  qr/\nSender: pertand\@email\.mondolink\.com\nContent-Type: text\/html\n\n<HTML><\/P>/, 'startofbody',
  qr/^Subject: "100% HERBALSENSATION"$/m, 'subj',
);

tstprefs ( "
  rewrite_header subject *****SPAM*****
" );

ok (sarun ("-d < data/spam/003", \&patterns_run_cb));
ok_all_patterns();

# folded fields that were rewritten are restored completely
tstprefs ( "
  report_safe 0
  rewrite_header subject *****SPAM*****
  rewrite_header from *****SPAM*****
" );

tstfile ( q{From: "Sender with a long name"
	<sender@example.net>
Subject: the first line
 and the second line
To: Recipient <recipient@example.net>
Message-ID: <folded@example.net>

XJS*C4JDBQADN1.NSBN3*2IDNEN*GTUBE-STANDARD-ANTI-UBE-TEST-EMAIL*C.34X
} );
my $munged = "$workdir/stripmarkup.munged";
sarun ("-L < $workdir/mail.txt");
move("$workdir/d.$testname/".test_number(), $munged) or die "move failed: $!";
sarun ("-d < $munged");
ok (!compare_text("$workdir/mail.txt", "$workdir/d.$testname/".test_number()));
