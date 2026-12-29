#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("dcc");

use constant HAS_DCC => !$RUNNING_ON_WINDOWS && eval { $_ = untaint_cmd("which cdcc"); chomp; -x };

use Test::More;
plan skip_all => "Tests don't work on windows" if $RUNNING_ON_WINDOWS;
plan skip_all => "Net tests disabled" unless conf_bool('run_net_tests');
plan skip_all => "DCC tests disabled" unless conf_bool('run_dcc_tests');
plan skip_all => "DCC executable not found in path" unless HAS_DCC;
plan tests => 14;

diag('Note: Failure may not be an SpamAssassin bug, as DCC tests can fail due to problems with the DCC servers.');


# ---------------------------------------------------------------------------

%patterns = (
  q{ spam reported to DCC }, 'dcc report',
);

tstprefs ("
  full     DCC_CHECK  eval:check_dcc()
  tflags   DCC_CHECK  net autolearn_body
  priority DCC_CHECK  10
  dns_available no
  use_dcc 1
  meta X_META_POS DCC_CHECK
  meta X_META_NEG !DCC_CHECK
  score DCC_CHECK 3.3
  score X_META_POS 3.3
  score X_META_NEG 3.3
");

ok sarun ("-t -D info -r < data/spam/gtubedcc.eml 2>&1", \&patterns_run_cb);
ok_all_patterns();
ok sarun ("-t -D info -r < data/spam/gtubedcc_crlf.eml 2>&1", \&patterns_run_cb);
ok_all_patterns();

%patterns = (
  q{ 3.3 DCC_CHECK }, 'dcc',
  q{ 3.3 X_META_POS }, 'pos',
);
%anti_patterns = (
  q{ X_META_NEG }, 'neg',
);

ok sarun ("-t < data/spam/gtubedcc.eml 2>&1", \&patterns_run_cb);
ok_all_patterns();
ok sarun ("-t < data/spam/gtubedcc_crlf.eml 2>&1", \&patterns_run_cb);
ok_all_patterns();

# check_dcc_reputation_range() rules wait for an answer of dccifd that is late
use Socket;
socketpair(my $dccifd, my $sock, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die;
my $sa = create_saobj({ dont_copy_prefs => 1 });
$sa->init(0);
my ($dcc) = grep { ref $_ eq 'Mail::SpamAssassin::Plugin::DCC' }
  $sa->{plugins}->get_loaded_plugins_list();
my $pms = Mail::SpamAssassin::PerMsgStatus->new($sa, $sa->parse("Subject: x\n\nx\n"));
$pms->{dcc_sock} = $sock;
$pms->{dcc_range_callbacks} = [ [undef, 99, 100, 'DCC_REPUT'] ];
$dcc->check_tick({ permsgstatus => $pms });
is(scalar @{$pms->{dcc_range_callbacks}}, 1, 'rule waits for dccifd');
syswrite($dccifd, "A\nA\nX-DCC-x-Metrics: host 1; bulk Body=many rep=99%\n\n");
close $dccifd;
$dcc->check_tick({ permsgstatus => $pms });
is(scalar @{$pms->{dcc_range_callbacks}}, 0, 'rule is done after the answer');
