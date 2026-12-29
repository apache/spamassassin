#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("authres");

use Test::More;
plan tests => 65;

# ---------------------------------------------------------------------------

tstpre ("
loadplugin Mail::SpamAssassin::Plugin::AuthRes
");

## with internal networks

tstprefs("
  clear_internal_networks
  clear_trusted_networks
  internal_networks 212.17.35.15
  trusted_networks 212.17.35.15
  trusted_networks 141.154.95.22
");

%patterns = (
        'parsing Authentication-Results: authrestest1int', 'hdr1',
        'parsing Authentication-Results: authrestest2int', 'hdr2',
        'parsing Authentication-Results: authrestest3int', 'hdr3',
        'parsing Authentication-Results: authrestest4int', 'hdr4',
        'parsing Authentication-Results: authrestest5int', 'hdr5',
        'parsing Authentication-Results: authrestest6int', 'hdr6',
        'authres: results: dkim=pass dmarc=none spf=pass', 'results',
            );

%anti_patterns = (
        'parsing Authentication-Results: authrestest7tru', 'hdr7',
        'parsing Authentication-Results: authrestest8ext', 'hdr8',
        'authres: no Authentication-Results headers found', 'nohdr',
        'authres: skipping header,', 'skipping',
            );

sarun ("-D authres -L -t < data/nice/authres 2>&1", \&patterns_run_cb);
ok_all_patterns();


## with trusted networks included

tstprefs("
  clear_internal_networks
  clear_trusted_networks
  internal_networks 212.17.35.15
  trusted_networks 212.17.35.15
  trusted_networks 141.154.95.22

  authres_networks trusted
");

%patterns = (
        'parsing Authentication-Results: authrestest1int', 'hdr1',
        'parsing Authentication-Results: authrestest2int', 'hdr2',
        'parsing Authentication-Results: authrestest3int', 'hdr3',
        'parsing Authentication-Results: authrestest4int', 'hdr4',
        'parsing Authentication-Results: authrestest5int', 'hdr5',
        'parsing Authentication-Results: authrestest6int', 'hdr6',
        'parsing Authentication-Results: authrestest7tru', 'hdr7',
        'authres: results: dkim=pass dmarc=none spf=pass', 'results',
            );

%anti_patterns = (
        'parsing Authentication-Results: authrestest8ext', 'hdr8',
        'authres: no Authentication-Results headers found', 'nohdr',
        'authres: skipping header,', 'skipping',
            );

sarun ("-D authres -L -t < data/nice/authres 2>&1", \&patterns_run_cb);
ok_all_patterns();


## with all networks (test ignore also)

tstprefs("
  clear_internal_networks
  clear_trusted_networks
  internal_networks 212.17.35.15
  trusted_networks 212.17.35.15
  trusted_networks 141.154.95.22

  authres_networks all
  authres_ignored_authserv authrestest3int authrestest4int
");

%patterns = (
        'parsing Authentication-Results: authrestest1int', 'hdr1',
        'parsing Authentication-Results: authrestest2int', 'hdr2',
        'parsing Authentication-Results: authrestest3int', 'hdr3',
        'parsing Authentication-Results: authrestest4int', 'hdr4',
        'parsing Authentication-Results: authrestest5int', 'hdr5',
        'parsing Authentication-Results: authrestest6int', 'hdr6',
        'parsing Authentication-Results: authrestest7tru', 'hdr7',
        'parsing Authentication-Results: authrestest8ext', 'hdr8',
        'authres: results: dkim=pass dmarc=none spf=pass', 'results',
        'authres: skipping header, ignored authserv: authrestest3int', 'skip3',
        'authres: skipping header, ignored authserv: authrestest4int', 'skip4',
            );

%anti_patterns = (
        'authres: no Authentication-Results headers found', 'nohdr',
            );

sarun ("-D authres -L -t < data/nice/authres 2>&1", \&patterns_run_cb);
ok_all_patterns();

## with all networks (test trusted also)

tstprefs("
  clear_internal_networks
  clear_trusted_networks
  internal_networks 212.17.35.15
  trusted_networks 212.17.35.15
  trusted_networks 141.154.95.22

  authres_networks all
  authres_trusted_authserv authrestest6int
");

%patterns = (
        'dbg: authres: skipping header, authserv not trusted: authrestest1int', 'skip1',
        'dbg: authres: skipping header, authserv not trusted: authrestest2int', 'skip2',
        'dbg: authres: skipping header, authserv not trusted: authrestest3int', 'skip3',
        'dbg: authres: skipping header, authserv not trusted: authrestest4int', 'skip4',
        'dbg: authres: skipping header, authserv not trusted: authrestest5int', 'skip5',
        'dbg: authres: skipping header, authserv not trusted: authrestest7tru', 'skip6',
        'dbg: authres: skipping header, authserv not trusted: authrestest8ext', 'skip7',
        'parsing Authentication-Results: authrestest6int', 'parsing',
        'authres: results: dkim=fail', 'results',
            );

%anti_patterns = (
        'authres: no Authentication-Results headers found', 'nohdr',
            );

sarun ("-D authres -L -t < data/nice/authres 2>&1", \&patterns_run_cb);
ok_all_patterns();

## the envelope sender that a reused SPF result is for (bug 8669)

tstlocalrules("
  header SPF_OK  eval:check_for_spf_pass()
  header SPF_WL  eval:check_for_spf_welcomelist_from()
");

foreach (
  # smtp.mailfrom, envelope sender, welcomelist_auth, hit
  [ 'example.com',       'user@example.com',     '*@example.com',     1 ],
  [ '@Example.com',      'user@example.com',     'user@example.com',  1 ],
  [ 'user@example.com',  'user@example.com',     'user@example.com',  1 ],
  [ 'other@example.com', 'user@example.com',     'user@example.com',  0 ],
  [ 'example.org',       'user@example.com',     '*@example.com',     0 ],
  [ 'example.com',       'user@sub.example.com', '*@sub.example.com', 0 ],
  [ 'ample.com',         'user@example.com',     '*@example.com',     0 ],
  [ 'example.com',       'user@example.com.example.org', '*@example.com.example.org', 0 ],
  [ 'mail.example.com',  'user@mail-example.com', '*@mail-example.com', 0 ],
) {
  my ($mailfrom, $sender, $welcome, $hit) = @$_;
  tstprefs("
    clear_internal_networks
    clear_trusted_networks
    internal_networks 212.17.35.15
    trusted_networks 212.17.35.15
    welcomelist_auth $welcome
  ");
  my $msg = "$workdir/authres_sender.eml";
  open(my $fh, '>', $msg) or die $!;
  print $fh <<"END";
Return-Path: <$sender>
Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=$mailfrom
Received: from mail.example.com (mail.example.com [141.154.95.22])
	by mx.example.net (Postfix) with ESMTP id 830E5115158
	for <user\@example.net>; Tue, 15 May 2001 23:40:33 +0000
From: user\@example.com
Subject: test
Message-Id: <1\@example.com>

test
END
  close($fh) or die $!;
  %patterns = (q{ SPF_OK } => 'pass');
  %anti_patterns = ();
  ($hit ? \%patterns : \%anti_patterns)->{' SPF_WL '} = "$mailfrom, $sender";
  sarun ("-L -t < $msg", \&patterns_run_cb);
  ok_all_patterns();
}

## hardfail, "none" in a comment, an unsigned message

tstlocalrules("
  header SPF_FAILED   eval:check_for_spf_fail()
  full   DKIM_SIGNED  eval:check_dkim_signed()
");
tstprefs("
  clear_internal_networks
  clear_trusted_networks
  internal_networks 212.17.35.15
  trusted_networks 212.17.35.15
");
open(my $fh, '>', "$workdir/authres_none.eml") or die $!;
print $fh <<'END';
Authentication-Results: mx.example.net; spf=hardfail
	smtp.mailfrom=example.com; dkim=none header.d=none
Authentication-Results: mx.example.net; dmarc=fail (policy; none applied)
	header.from=example.com
Received: from mail.example.com (mail.example.com [141.154.95.22])
	by mx.example.net (Postfix) with ESMTP id 830E5115158
	for <user@example.net>; Tue, 15 May 2001 23:40:33 +0000
From: user@example.com
Subject: test
Message-Id: <1@example.com>

test
END
close($fh) or die $!;
%patterns = (
  q{ SPF_FAILED } => 'hardfail',
  'authres: results: dkim=none dmarc=fail spf=hardfail' => 'comment',
);
%anti_patterns = (q{ DKIM_SIGNED } => 'not signed');
sarun ("-D authres -L -t < $workdir/authres_none.eml 2>&1", \&patterns_run_cb);
ok_all_patterns();
