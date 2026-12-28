#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("sa_txrep");

use Test::More;

my @dbmods = grep eval "require $_", ('DB_File', 'GDBM_File', 'SDBM_File');
plan skip_all => "No db module is available" unless @dbmods;
plan tests => 13 * @dbmods;

# ---------------------------------------------------------------------------

my $rules = q(
    add_header all Status "_YESNO_, score=_SCORE_ required=_REQD_ tests=_TESTS_ autolearn=_AUTOLEARN_ version=_VERSION_"
    # Needed for TXREP to run
    header TXREP eval:check_senders_reputation()
    priority TXREP 1000
    # Fixed message scores to keep track of correct scoring
    header   FORGED_GMAIL_RCVD	eval:check_for_forged_gmail_received_headers()

    header   TEST_NOREALNAME    From =~ /^["\s]*\<?\S+\@\S+\>?\s*$/
    score    TEST_NOREALNAME    5

    header   FROM_2_EMAILS      From =~ /(?:^|<|"| )([\w+.-]+\@[\w.-]+\.\w\w++)(?:[^\n\w<]{0,80})?<(?!\1)[^\n\s]*\@/i
);

%txrep_pattern0 = (
  q{ 0.0 TXREP } => 'Score normalizing',
);

%txrep_pattern1 = (
  q{ 1.2 TXREP } => 'Score normalizing',
);

%txrep_pattern2 = (
  q{ -25 TXREP } => 'Score normalizing',
);

%txrep_pattern3 = (
  q{ -90 TXREP } => 'Score normalizing',
);

%txrep_pattern0a = (
  q{ 0.0 TXREP } => 'Score normalizing',
);

%txrep_pattern1a = (
  q{ 1.1 TXREP } => 'Score normalizing',
);

%txrep_pattern2a = (
  q{ -25 TXREP } => 'Score normalizing',
);

%txrep_pattern3a = (
  q{ -36 TXREP } => 'Score normalizing',
);

%txrep_pattern3b = (
  q{ -1.0 TXREP } => 'Score normalizing',
);

%txrep_pattern4 = (
  q{ 3.3 TXREP } => 'Score normalizing',
);

%txrep_pattern5 = (
  q{ -5.0 TXREP } => 'Score normalizing',
);

# %d makes it another message
my $spf_mail = q{Received-SPF: pass (mx.example.net: domain of sender@example.com designates
 192.0.2.1 as permitted sender) client-ip=192.0.2.1;
 envelope-from=<sender@example.com>; helo=out.example.com;
Received: from out.example.com (out.example.com [192.0.2.1])
 by mx.example.net (Postfix) with ESMTP id 4ABC12DEF for <rcpt@example.net>;
 Tue, 22 Dec 2026 01:00:00 +0000 (UTC)
From: Sender <sender@example.com>
To: rcpt@example.net
Subject: test
Date: Tue, 22 Dec 2026 01:00:00 +0000

This is message %d.
};

# the same without SPF, and through another relay before that one: a scan uses
# the last relay's IP at a low score, and the first untrusted one's at a high
my $relay_mail = $spf_mail;
$relay_mail =~ s/^Received-SPF: .*?(?=^Received: )//ms or die;
$relay_mail =~ s/^(?=From: )/Received: from [203.0.113.9] (unknown [203.0.113.9])
 by out.example.com (Postfix) with ESMTP id 4ABC12DEE;
 Tue, 22 Dec 2026 00:59:58 +0000 (UTC)
/m or die;

tstpre ("
  loadplugin Mail::SpamAssassin::Plugin::TxRep
  loadplugin Mail::SpamAssassin::Plugin::SPF
");
# load TxRep before Bayes, its learn has to work in any order
rename ("$siterules/zz_test.pre", "$siterules/00_test.pre") or die;

# only use rules defined here in tstprefs()
clear_localrules();

# Run entire set of tests with each available xxx_File module
foreach my $dbmodule (@dbmods) {
  diag "Testing with $dbmodule";

  tstprefs ("
  use_txrep 1
  auto_welcomelist_path ./$userstate/txreptest
  auto_welcomelist_file_mode 0755
  auto_welcomelist_db_modules $dbmodule
  $rules
  ");
  unlink("./$userstate/txreptest", "./$userstate/txreptest.pag", "./$userstate/txreptest.dir", "./$userstate/txreptest.mutex");

  %patterns = ();
  %anti_patterns = %txrep_pattern0;
  sarun ("-L -t < data/txrep/0", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  # feed TxRep
  sarun ("-L -t < data/txrep/1", \&patterns_run_cb);
  sarun ("-L -t < data/txrep/2", \&patterns_run_cb);

  %patterns = %txrep_pattern1;
  %anti_patterns = ();
  sarun ("-L -t < data/txrep/3", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  %patterns = %txrep_pattern2;
  %anti_patterns = ();
  sarun ("--add-addr-to-welcomelist=test1\@gmail.com");
  sarun ("-L -t < data/txrep/4", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  %patterns = %txrep_pattern3;
  %anti_patterns = ();
  sarun ("-L -t < data/txrep/5", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  tstprefs("
  use_txrep 1
  txrep_min_score undef
  auto_welcomelist_path ./$userstate/txreptest
  auto_welcomelist_file_mode 0755
  auto_welcomelist_db_modules $dbmodule
  txrep_weight_email 10
  $rules
  ");
  unlink("./$userstate/txreptest", "./$userstate/txreptest.pag", "./$userstate/txreptest.dir", "./$userstate/txreptest.mutex");

  %patterns = ();
  %anti_patterns = %txrep_pattern0a;
  sarun ("-L -t < data/txrep/0", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  # feed TxRep
  sarun ("-L -t < data/txrep/1", \&patterns_run_cb);
  sarun ("-L -t < data/txrep/2", \&patterns_run_cb);

  %patterns = %txrep_pattern1a;
  %anti_patterns = ();
  sarun ("-L -t < data/txrep/3", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  %patterns = %txrep_pattern2a;
  %anti_patterns = ();
  sarun ("--add-addr-to-welcomelist=test1\@gmail.com");
  sarun ("-L -t < data/txrep/4", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  %patterns = %txrep_pattern3a;
  %anti_patterns = ();
  sarun ("-L -t < data/txrep/5", \&patterns_run_cb);
  ok_all_patterns();

  tstprefs("
  use_txrep 1
  txrep_min_score -1.0
  auto_welcomelist_path ./$userstate/txreptest
  auto_welcomelist_file_mode 0755
  auto_welcomelist_db_modules $dbmodule
  txrep_weight_email 10
  $rules
  ");

  %patterns = %txrep_pattern3b;
  %anti_patterns = ();
  sarun ("-L -t < data/txrep/5", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  # sa-learn changes the reputations that a scan with an SPF pass used
  tstprefs("
  use_txrep 1
  use_bayes 0
  auto_welcomelist_path ./$userstate/txreptest
  auto_welcomelist_file_mode 0755
  auto_welcomelist_db_modules $dbmodule
  header SPF_PASS eval:check_for_spf_pass()
  score SPF_PASS -0.001
  $rules
  ");
  unlink("./$userstate/txreptest", "./$userstate/txreptest.pag", "./$userstate/txreptest.dir", "./$userstate/txreptest.mutex");

  %patterns = ();
  %anti_patterns = ();
  tstfile (sprintf($spf_mail, 1));
  sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
  salearnrun ("-L --spam $workdir/mail.txt");
  clear_pattern_counters();

  %patterns = %txrep_pattern4;
  tstfile (sprintf($spf_mail, 2));
  sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  # sa-learn corrects a message that TxRep and Bayes learned as ham
  tstprefs("
  use_txrep 1
  use_bayes 1
  bayes_auto_learn 0
  bayes_path ./$userstate/bayes_$dbmodule
  auto_welcomelist_path ./$userstate/txreptest
  auto_welcomelist_file_mode 0755
  auto_welcomelist_db_modules $dbmodule
  $rules
  ");
  unlink("./$userstate/txreptest", "./$userstate/txreptest.pag", "./$userstate/txreptest.dir", "./$userstate/txreptest.mutex");

  %patterns = ();
  tstfile (sprintf($spf_mail, 3));
  salearnrun ("-L --ham $workdir/mail.txt");
  salearnrun ("-L --spam $workdir/mail.txt");
  clear_pattern_counters();

  %patterns = %txrep_pattern4;
  tstfile (sprintf($spf_mail, 4));
  sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
  ok_all_patterns();
  clear_pattern_counters();

  # sa-learn corrects a message that was scanned, and learned as spam: Bayes
  # has TxRep forget it first, and both change the reputations that the scan
  # used, those of an SPF pass, or of the relay that its score chose
  foreach my $mail ($spf_mail, $relay_mail) {
    tstprefs("
    use_txrep 1
    use_bayes 1
    bayes_auto_learn 0
    bayes_path ./$userstate/bayes_$dbmodule
    auto_welcomelist_path ./$userstate/txreptest
    auto_welcomelist_file_mode 0755
    auto_welcomelist_db_modules $dbmodule
    header SPF_PASS eval:check_for_spf_pass()
    score SPF_PASS -0.001
    header TEST_SUBJECT Subject =~ /test/
    score TEST_SUBJECT 5
    $rules
    ");
    unlink("./$userstate/txreptest", "./$userstate/txreptest.pag", "./$userstate/txreptest.dir", "./$userstate/txreptest.mutex");

    %patterns = ();
    tstfile (sprintf($mail, 5));
    sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
    salearnrun ("-L --spam $workdir/mail.txt");
    salearnrun ("-L --ham $workdir/mail.txt");
    clear_pattern_counters();

    %patterns = %txrep_pattern5;
    tstfile (sprintf($mail, 6));
    sarun ("-L -t < $workdir/mail.txt", \&patterns_run_cb);
    ok_all_patterns();
    clear_pattern_counters();
  }
}
