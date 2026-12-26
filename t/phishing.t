#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("phishing");

use Test::More;
plan tests => 12;

my $conf = <<'END';
  loadplugin Mail::SpamAssassin::Plugin::Phishing

  phishing_openphish_feed data/phishing/openphish-feed.txt
  phishing_phishtank_feed data/phishing/phishtank-feed.csv
  phishing_phishstats_feed data/phishing/phishstats-feed.csv

  body     URI_PHISHING   eval:check_phishing()
  describe URI_PHISHING   Url match phishing in feed
  body     URI_PHISHING2  eval:check_phishing()
END

tstprefs("
	$conf
");

%patterns_openphish = (
  q{ URI_PHISHING } => 'OpenPhish',
  q{ URI_PHISHING2 } => 'second rule',
);

# the same link with an encoded letter (bug 8668)
my $encoded = "$workdir/phishing_encoded.eml";
open(my $in, '<', 'data/spam/phishing_openphish.eml') or die $!;
open(my $out, '>', $encoded) or die $!;
while (<$in>) { s/login/%6Cogin/; print $out $_ }
close($in); close($out) or die $!;

%patterns_phishtank = (
  q{ URI_PHISHING } => 'PhishTank',
);

%patterns_phishstats = (
  q{ URI_PHISHING } => 'PhishStats',
);

%patterns = %patterns_openphish;
sarun ("-L -t < data/spam/phishing_openphish.eml", \&patterns_run_cb);
ok_all_patterns();

%patterns = %patterns_openphish;
sarun ("-L -t < $encoded", \&patterns_run_cb);
ok_all_patterns();

%patterns = %patterns_phishtank;
sarun ("-L -t < data/spam/phishing_phishtank.eml", \&patterns_run_cb);
ok_all_patterns();

%patterns = %patterns_phishstats;
sarun ("-L -t < data/spam/phishing_phishstats.eml", \&patterns_run_cb);
ok_all_patterns();

tstprefs(
	$conf . "phishing_uri_noparam 1"
);

%patterns = %patterns_openphish;
sarun ("-L -t < data/spam/phishing_openphish.eml", \&patterns_run_cb);
ok_all_patterns();

%patterns = %patterns_openphish;
sarun ("-L -t < $encoded", \&patterns_run_cb);
ok_all_patterns();

%patterns = %patterns_phishtank;
sarun ("-L -t < data/spam/phishing_phishtank.eml", \&patterns_run_cb);
ok_all_patterns();

%patterns = %patterns_phishstats;
sarun ("-L -t < data/spam/phishing_phishstats.eml", \&patterns_run_cb);
ok_all_patterns();
