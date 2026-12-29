#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("recips");

use Test::More tests => 7;

# ---------------------------------------------------------------------------

%patterns = ( q{ SORTED_RECIPS } => '',
	      q{ SUSPICIOUS_RECIPS } => '');
%anti_patterns = ( );

sarun ("-L -t < data/spam/010", \&patterns_run_cb);
ok_all_patterns();

%patterns = ( q{ SUSPICIOUS_RECIPS } => '');
%anti_patterns = ( q{ SORTED_RECIPS } => '');

sarun ("-L -t < data/spam/011", \&patterns_run_cb);
ok_all_patterns();

%patterns = ( );
%anti_patterns = ( q{ SORTED_RECIPS } => '',
		   q{ SUSPICIOUS_RECIPS } => '');

sarun ("-L -t < data/nice/006", \&patterns_run_cb);
ok_all_patterns();

# addresses without "@"
{
  my $sa = create_saobj();
  $sa->init(0);
  my $warnings = 0;
  local $SIG{__WARN__} = sub { $warnings++ };
  my $mail = $sa->parse("To: " . join(', ', map { "<user$_>" } 1..10) . "\n\ntest\n");
  $sa->check($mail)->finish;
  $mail->finish;
  is($warnings, 0, 'no warnings for addresses without "@"');
}
