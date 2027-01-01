#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("header");
use Test::More tests => 42;

# ---------------------------------------------------------------------------

tstprefs('
  # exists
  header TEST_EXISTS1 exists:To
  header TEST_EXISTS2 exists:Not-Exist

  # if-unset
  header TEST_UNSET1 Not-Exist =~ /./
  header TEST_UNSET2 Not-Exist =~ /^UNSET$/ [if-unset: UNSET]
  header TEST_UNSET3 Not-Exist =~ /^NOT$/ [if-unset: UNSET]

  # exists should not leak to a redefined test
  header TEST_LEAK1 exists:Not-Exist
  header TEST_LEAK1 To =~ /notexist/

  # if-unset should not leak to a redefined test
  header TEST_LEAK2 Not-Exist =~ /^UNSET$/ [if-unset: UNSET]
  header TEST_LEAK2 Not-Exist =~ /^UNSET$/

  # op should not leak to a redefined test
  header TEST_LEAK3 To !~ /./
  header TEST_LEAK3 To =~ /notfound/

  # Test 4.0 :first :last parser
  header HEADER_FIRST1 X-Hashcash:first =~ /^0:040315:test@example.com:69781c87bae95c03$/
  header HEADER_LAST1 X-Hashcash:last =~ /^1:20:040806:test1@example.com:test=foo:482b788d12eb9b56:2a3349$/
  header HEADER_ALL1 X-Hashcash =~ /^0:040315:.*1:20:040806:/s

  # Meta should evaluate all
  meta TEST_META (TEST_EXISTS1 && TEST_UNSET2 && HEADER_FIRST1 && HEADER_LAST1 && HEADER_ALL1)

  # ALL newlines (Bug 8121)
  header TEST_ALL1 ALL =~ /\nTo: announce@ximian\.com\nContent-Type:/
  # ALL selector
  header TEST_ALL2 ALL-TRUSTED =~ /\nDelivered-To: jm@netnoteinc.com\nReceived:/
  header TEST_ALL3 ALL-UNTRUSTED =~ /\nDelivered-To:/
');

%patterns = (
  q{ 1.0 TEST_EXISTS1 }, '',
  q{ 1.0 TEST_UNSET2 }, '',
  q{ 1.0 HEADER_FIRST1 }, '',
  q{ 1.0 HEADER_LAST1 }, '',
  q{ 1.0 HEADER_ALL1 }, '',
  q{ 1.0 TEST_META }, '',
  q{ 1.0 TEST_ALL1 }, '',
  q{ 1.0 TEST_ALL2 }, '',
);
%anti_patterns = (
  q{ TEST_EXISTS2 }, '',
  q{ TEST_UNSET1 }, '',
  q{ TEST_UNSET3 }, '',
  q{ TEST_LEAK1 }, '',
  q{ TEST_LEAK2 }, '',
  q{ TEST_LEAK3 }, '',
  q{ TEST_ALL3 }, '',
);

ok (sarun ("-L -t < data/nice/001", \&patterns_run_cb));
ok_all_patterns();

##########################################

tstprefs('
  # Check for invalid header parsing (Bug 8342)

  header INVALID_FROM eval:check_invalid_from()
  score INVALID_FROM 2.0

  header INVALID_SENDER eval:check_invalid_sender()
  score INVALID_SENDER 2.0

  header INVALID_REPLY eval:check_invalid_replyto()
  score INVALID_REPLY 2.0
');

%patterns = (
    q{ 2.0 INVALID_FROM }, 'INVALID_FROM',
);
%anti_patterns = (
    q{ 2.0 INVALID_REPLY }, 'INVALID_REPLY',
    q{ 2.0 INVALID_SENDER }, 'INVALID_SENDER',
);

ok (sarun ("-L -t < data/spam/invalid_from", \&patterns_run_cb));
ok_all_patterns();

%patterns = (
    q{ 2.0 INVALID_SENDER }, 'INVALID_SENDER',
);
%anti_patterns = (
    q{ 2.0 INVALID_FROM }, 'INVALID_FROM',
    q{ 2.0 INVALID_REPLY }, 'INVALID_REPLY',
);

ok (sarun ("-L -t < data/spam/invalid_sender", \&patterns_run_cb));
ok_all_patterns();

%patterns = (
    q{ 2.0 INVALID_REPLY }, 'INVALID_REPLY',
);
%anti_patterns = (
    q{ 2.0 INVALID_FROM }, 'INVALID_FROM',
    q{ 2.0 INVALID_SENDER }, 'INVALID_SENDER',
);

ok (sarun ("-L -t < data/spam/invalid_replyto", \&patterns_run_cb));
ok_all_patterns();

##########################################

tstprefs('
  # Test 4.0 multiple :addr parser
  header TO1 To:addr =~ /(?:@.*?){1}/s
  header TONEG1 To:addr =~ /(?:@.*?){2}/s
  header CC1 Cc:addr =~ /(?:@.*?){5}/s
  header CCNEG1 Cc:addr =~ /(?:@.*?){6}/s
  header TOCC1 ToCc:addr =~ /(?:@.*?){6}/s
  header TOCCNEG1 ToCc:addr =~ /(?:@.*?){7}/s
  header __TO_COUNT To:addr =~ /^.+$/m
  tflags __TO_COUNT multiple
  meta TO2 __TO_COUNT == 1
  header __CC_COUNT Cc:addr =~ /^.+$/m
  tflags __CC_COUNT multiple
  meta CC2 __CC_COUNT == 5
  header __TOCC_COUNT ToCc:addr =~ /^.+$/m
  tflags __TOCC_COUNT multiple
  meta TOCC2 __TOCC_COUNT == 6

  header TEST_ILLEGAL eval:check_illegal_chars("Subject","0.00","2")
');

%patterns = (
  q{ 1.0 TO1 }, '',
  q{ 1.0 CC1 }, '',
  q{ 1.0 TOCC1 }, '',
  q{ 1.0 TO2 }, '',
  q{ 1.0 CC2 }, '',
  q{ 1.0 TOCC2 }, '',
);
%anti_patterns = (
  q{ TONEG }, '',
  q{ CCNEG }, '',
  q{ TOCCNEG }, '',
);

ok (sarun ("-L -t < data/nice/006", \&patterns_run_cb));
ok_all_patterns();

##########################################

# delete_header() uses each call's own pattern (Bug 8559)

my $sa = create_saobj({ dont_copy_prefs => 1 });
$sa->init(0);
my $msg = $sa->parse("X-Spam-Relays-Trusted: x\nX-Spam-Relays-Untrusted: x\nX-Spam-Status: No\n\nbody\n");
$msg->delete_header('X-Spam-Relays-Trusted');
ok (!defined $msg->get_header('X-Spam-Relays-Trusted') && defined $msg->get_header('X-Spam-Relays-Untrusted'));
$msg->delete_header('X-Spam-.*');
ok (!defined $msg->get_header('X-Spam-Relays-Untrusted') && !defined $msg->get_header('X-Spam-Status'));
$msg->finish();

# the line end of a field is not an illegal character
foreach (["h\xe8llo", 0], ["h\xe8ll\xf2", 1]) {
  my ($subject, $hit) = @$_;
  $msg = $sa->parse("Subject: $subject\n\nbody\n");
  my $status = $sa->check($msg);
  is ($status->get_names_of_tests_hit() =~ /\bTEST_ILLEGAL\b/ ? 1 : 0, $hit);
  $status->finish();
  $msg->finish();
}
$sa->finish();

