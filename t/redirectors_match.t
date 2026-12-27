#!/usr/bin/perl -T

use lib '.'; use lib 't';
use SATest; sa_t_init("redirectors_match");

use strict;
use Test::More;

require Mail::SpamAssassin::Plugin::Redirectors;
require Mail::SpamAssassin::URI;

sub make_conf {
  my $conf = { url_redirector_params => qr/(?:url|u)=(.*)/i };
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'bare.example', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, '.dotted.example', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, '.r.af.d.multi.example/tr/cl/', 'get');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'foo.example/tr/op/', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'bar.example/tr/op', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'baz.example/FOO', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'js.example', 'selenium');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, '.spa.example', 'selenium');
  # Mixed-case entries: the host is lowercased on add, so they match a
  # (always-lowercased) URL host. The path stays case-sensitive.
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'Mixed.Example', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, '.Dot.Mixed.Example', 'head');
  return $conf;
}

my @cases = (
  # Bare-domain entry: exact host + auto-www only, no other subdomains.
  [ 'https://bare.example/',          'head', 'bare domain matches exact host' ],
  [ 'https://www.bare.example/x',     'head', 'bare domain matches www subdomain' ],
  [ 'https://mail.bare.example/x',    undef,  'bare domain does NOT match other subdomains' ],

  # Leading-dot entry: subdomains only, NOT the bare domain itself.
  [ 'https://dotted.example/x',     undef,  'leading-dot does NOT match bare domain' ],
  [ 'https://www.dotted.example/x', 'head', 'leading-dot matches www subdomain' ],
  [ 'https://a.b.dotted.example/x', 'head', 'leading-dot matches deep subdomain' ],

  # Multi-label leading-dot: still excludes the bare-domain form.
  [ 'https://r.af.d.multi.example/tr/cl/abc',         undef, '.r.af.d.multi.example does NOT match its own bare form' ],
  [ 'https://x.r.af.d.multi.example/tr/cl/abc',       'get', '.r.af.d.multi.example matches subdomain' ],
  [ 'https://gfbgghj.r.af.d.multi.example/tr/cl/abc', 'get', '.r.af.d.multi.example matches deeper subdomain' ],

  # Path-prefix gating, trailing slash in config (/tr/op/).
  [ 'https://gfbgghj.r.af.d.multi.example/tr/op/abc', undef, 'path /tr/op blocked when only /tr/cl/ configured' ],
  [ 'https://foo.example/tr/op/abc', 'head', 'trailing-slash path matches /tr/op/abc' ],
  [ 'https://foo.example/tr/open',   undef, 'trailing-slash path does NOT match /tr/open' ],
  [ 'https://foo.example/tr/op/',    'head', 'trailing-slash path matches itself' ],
  [ 'https://foo.example/tr/op',     undef, 'trailing-slash path does NOT match bare /tr/op' ],

  # Path-prefix gating, no trailing slash in config (/tr/op).
  [ 'https://bar.example/tr/op',      'head', 'no-trailing-slash matches bare path' ],
  [ 'https://bar.example/tr/op/',     'head', 'no-trailing-slash matches with trailing slash' ],
  [ 'https://bar.example/tr/op/abc',  'head', 'no-trailing-slash matches with sub-path' ],
  [ 'https://bar.example/tr/op?x=1',  'head', 'no-trailing-slash matches with query string' ],
  [ 'https://bar.example/tr/op#frag', 'head', 'no-trailing-slash matches with fragment' ],
  [ 'https://bar.example/tr/open',    undef,  'no-trailing-slash does NOT match /tr/open' ],
  [ 'https://bar.example/tr/opfoo',   undef,  'no-trailing-slash does NOT match /tr/opfoo' ],
  
  # A percent-encoded host must still match a configured entry: the host is
  # decoded before the lookup, so encoding a dot cannot hide a redirector.
  [ 'https://bar%2Eexample/tr/op', 'head', 'encoded host still matches configured redirector' ],
  # An encoded slash is different, and must NOT be treated as a path
  # separator. There is no real "/" after the host here, so the whole of
  # "foo.example%2Ftr%2Fop%2Fabc" is the authority; decoding it yields
  # "foo.example/tr/op/abc", which is not a resolvable hostname and which no
  # MUA would fetch. The CPAN URI module reports the same host and an empty
  # path, and is_fqdn_valid() rejects it, so there is no evasion to see
  # through -- unlike the encoded dot above.
  [ 'https://foo.example%2Ftr%2Fop%2Fabc', undef, 'encoded slash does NOT split the authority into host and path' ],

  # Uppercase path
  [ 'https://baz.example/FOO', 'head', 'uppercase path' ],

  # A mixed-case entry is stored lowercased, so it matches the (lowercased) URL host.
  [ 'https://mixed.example/a',       'head', 'mixed-case exact entry matches a lowercase host' ],
  [ 'https://www.mixed.example/a',   'head', 'mixed-case exact entry matches its www form' ],
  [ 'https://sub.dot.mixed.example/a', 'head', 'mixed-case leading-dot entry matches a subdomain' ],

  # Selenium method round-trips through the entry.
  [ 'https://js.example/',           'selenium', 'selenium method on bare-domain entry' ],
  [ 'https://www.js.example/foo',    'selenium', 'selenium method on www subdomain' ],
  [ 'https://other.js.example/foo',  undef,      'bare-domain selenium does NOT match other subdomains' ],
  [ 'https://app.spa.example/foo',   'selenium', 'selenium method on leading-dot subdomain' ],
);

# A param value is only an embedded URI when it actually looks like one. A bare
# token (referral code, label) must NOT be turned into a fabricated http://<token>.
# Use a param list that includes the short params (r, redirect) that produced the
# original false positives on a newsletter site, not just url/u.
my $embedded_conf =
  { url_redirector_params => qr/(?:url|u|uri|r|redir|redirect)=(.*)/i };
my @embedded = (
  # [ uri, expected_extraction (undef = no embedded uri), desc ]
  [ 'https://safe.example/?url=https://evil.example/path', 'https://evil.example/path',
    'explicit scheme is extracted' ],
  [ 'https://safe.example/?url=evil.example/landing', 'http://evil.example/landing',
    'bare host.tld/path is extracted' ],
  [ 'https://safe.example/?url=//evil.example/path', 'http://evil.example/path',
    'scheme-relative //host is extracted' ],
  [ 'https://safe.example/?url=//////evil.example/path', 'http://evil.example/path',
    'scheme-relative host with padded slash run is extracted' ],
  [ 'https://login.provider.example//////////////////////////////common/oauth2/v2.0/authorize?state=1202',
    undef,
    'slash run followed by a dotless path segment is NOT an embedded uri' ],
  [ 'https://safe.example/?url=////////', undef,
    'bare slash run with no host is NOT an embedded uri' ],
  [ 'https://safe.example/?url=https%253A%252F%252Fevil.example%252Fpath',
    'https://evil.example/path',
    'double-encoded scheme is decoded' ],
  [ 'https://safe.example/?url=https://evil.example/path&utm_source=news&id=42',
    'https://evil.example/path',
    'extraction stops at the parameter boundary, not end of querystring' ],
  [ 'https://safe.example/?url=https%3A%2F%2Fevil.example%2Fpath&utm_source=news',
    'https://evil.example/path',
    'encoded target stops at the parameter boundary' ],
  # Modelled on a real sample: a padded slash run in the path plus a
  # double-encoded uri= target and trailing binary padding. The uri= target is
  # the real destination and must come back clean.
  [ 'https://login.provider.example//////////////////////////////common/oauth2/v2.0/authorize?state=1202&scope=openid+profile+https%253A%252F%252Fgraph.provider.example%252FUser.Read&prompt=none&client_id=967ac14a-0b4d-4175-ab8d-694fdba23afa&uri=https%253A%252F%252Fdeveloper.target.example%252Fdashboard%252Fsession%252Fuser%252Fverify%252Fstep1&%255Ca3edq%250C+2e4c%250D%250A%2593bb66f835%2509%258C2979X%25BCint+Builder.Decode%250A%2509Context+%253A%253D+FlowEmail+%255B+OffsetStream+%253A=%2520Token%2509Data%2520%257C%2520Email%257Dfor%2520Stream%253A%253DPayloadBuilder+;+ValueContext+%257D+Trace%250A%2509Decode+.+SignalVector+%257B%2520Offset%257D%250Aa78c998ef06b569e%2597%25E9%252A%25CBa93627d06a07eba872664f4a92c74eae25f60308d1cad09a16e7beef0b79c03d8bd7528c4a7efc8bdb3fc053evar%252BVector-Secret%25250A%252509Decode%252B%25253B%252BBuffer%25250A%252509Encode%252B-%252BSession%25250A%252509Decode%252B%25255D%252BPayload%25250A%252509Offset%252B%25252B%252BBuilder%25250A%252509Builder%252B%252528%252BToken%25250A%252509Encode%252B.%252BKey%25250A%252509Context%252B%25257B%252BToken%25250A%25257D%25250Aelse%252BDecode%25252CBuilder%25250A%252509Stream%252B%25253A%25253D%252BHeader%25250A%252509Vector%252B%252526%252BVector%25250A%252509Payload%252B%25253D%252BBuilder%25250A%252509Value%252B%25257C%252BPayload%25250A%252509Secret%252B%25253D%252BBuffer%25250A%25257D%25250Aswitch%252BPayload%25252CSession%25250A%252509Payload%252B%252529%252BToken%25250A%252509Payload%252B%252526%252BBuilder%25250A%252509Data%252B%25257C%252BDecode%25250A%252509Secret%252B%25255B%252BStream%25250A%25257D%25250Astring%252BBody%252529Session%25250A%252509Session%252B%252528%252BTrace%25250A%252509Buffer%252B%25257B%252BSession%25250A%252509Vector%252B%25252A%252BVector%25250A%252509Context%252B%25253B%252BToken%25250A%252509Value%252B%25252A%252BData%25250A%252509Encode%252B%25253B%252BFlow%25250A%252509Trace%252B%252529%252BTrace%25250A%25257D%25250Aint%252BToken%25257CSignal%25250A%252509Header%252B%25255D%252BFlow%25250A%252509Body%252B.%252BKey%25250A%252509Vector%252B%252528%252BSignal%25250A%252509Session%252B%25252C%252BData%25250A%25257D%25250Ac2FuZGVlcEBmdmNvbS5hZQ==',
    'https://developer.target.example/dashboard/session/user/verify/step1',
    'padded oauth lure yields the real embedded target' ],
  [ 'https://safe.example/?url=evil.example%2Fp%3Fx%3D1%26tid%3Dgood.example',
    'http://evil.example/p?x=1&tid=good.example',
    'encoded separators stay inside the embedded value' ],
  # An embedded target under a parameter name that is NOT in the configured
  # param list is still found by the bare-embedded-URI fallback. That fallback
  # looks for a literal "//", so it has to recognise the encoded separators
  # too, both single (%3A%2F%2F) and double (%253A%252F%252F) encoded.
  [ 'https://safe.example/?foo=https://plain.example', 'https://plain.example',
    'unlisted param with a plain embedded uri is extracted' ],
  [ 'https://safe.example/?foo=https%3A%2F%2Fplain.example', 'https://plain.example',
    'unlisted param with an encoded embedded uri is extracted' ],
  [ 'https://safe.example/?foo=https%253A%252F%252Fplain.example', 'https://plain.example',
    'unlisted param with a double-encoded embedded uri is extracted' ],
  # ...and the fallback must not truncate the embedded URL at its own encoded
  # query separator: only a real "&" ends the value. Matching the encoded form
  # in place (rather than searching a decoded copy of the querystring) is what
  # keeps %26 inside the value here.
  [ 'https://safe.example/?foo=https%3A%2F%2Fevil.example%2Fp%3Fx%3D1%26tid%3Dgood.example',
    'https://evil.example/p?x=1&tid=good.example',
    'unlisted param keeps encoded separators inside the embedded value' ],
  [ 'https://safe.example/?foo=https%253A%252F%252Fevil.example%252Fp%253Fa%253D1%2526b%253D2',
    'https://evil.example/p?a=1&b=2',
    'unlisted param keeps double-encoded separators inside the embedded value' ],
  # Only the path and query are searched, so the wrapper's own host does not
  # have to look like one worth following: a dotless intranet host can still
  # be hiding a target in its querystring.
  [ 'https://localhost/?url=https://evil.example/path', 'https://evil.example/path',
    'a dotless host is still searched for an embedded uri' ],
  [ 'https://news.example/signup?foo=bar&r=to8ex', undef,
    'bare referral token (r=) is NOT an embedded uri' ],
  [ 'https://open.news.example/notes?utm_campaign=open-in-app&redirect=app-store-no-desktop', undef,
    'bare hyphenated label (redirect=) is NOT an embedded uri' ],
);

# [ Location, absolute URL or undef ], for a request to $loc_base
my $loc_base = 'https://redir.example/b/c?x=1';
my @locations = (
  [ 'http://dest.example/a/../g', 'http://dest.example/a/../g' ],
  [ '/g',                         'https://redir.example/g' ],
  [ 'g',                          'https://redir.example/b/g' ],
  [ './g?y=2',                    'https://redir.example/b/g?y=2' ],
  [ '../../../g',                 'https://redir.example/g' ],
  [ '?y=2',                       'https://redir.example/b/c?y=2' ],
  [ 'g?u=http://dest.example/',   'https://redir.example/b/g?u=http://dest.example/' ],
  [ '//dest.example/g',           'https://dest.example/g' ],
  [ '///dest.example/g',          'https://dest.example/g' ],
  [ '/\\dest.example/g?h=\\',     'https://dest.example/g?h=\\' ],
  [ 'http:\\\\dest.example\\g',    'http://dest.example/g' ],
  [ 'http:/dest.example/g',       'http://dest.example/g' ],
  [ 'http:dest.example/g',        'http://dest.example/g' ],
  [ 'https:/g',                   'https://redir.example/g' ],
  [ 'https:g',                    'https://redir.example/b/g' ],
  [ " /\t/dest.example/g ",       'https://dest.example/g' ],
  [ 'mailto:g@dest.example',      undef ],
  [ 'JavaScript:g()',             undef ],
);

# +3 wrapper-param checks, +6 clear_url_redirector checks, +4 restore checks,
# +2 is_admin checks, +3 user preferences checks,
# +13 url_redirector_selenium_resource checks, +2 custom user agent checks
# +3 walk-redirects embedded-fallback checks
# +2 plain-200 record+embedded checks, +2 redir_url_500 real-vs-synthesized checks
# +2 real-301 follow checks, +2 meta-refresh 200 follow + no-record checks,
# +1 check for two Location headers, +2 relative redirect checks
plan tests => scalar(@cases) + scalar(@embedded) + 3 + 6 + 4 + 2 + 3 + 13 + 2 + 3 + 2 + 2 + 2 + 2
  + scalar(@locations) + 1 + 2;

for my $c (@cases) {
  my ($uri, $expect_method, $desc) = @$c;
  my $conf = make_conf();
  my $r = Mail::SpamAssassin::Plugin::Redirectors::_lookup_redirector(
            Mail::SpamAssassin::URI->new($uri), $conf);
  if (defined $expect_method) {
    is(($r ? $r->{method} : undef), $expect_method, $desc);
  } else {
    ok(!$r, $desc);
  }
}

for my $c (@locations) {
  my ($location, $expect) = @$c;
  is(Mail::SpamAssassin::Plugin::Redirectors::_absolute_location($location, $loc_base),
     $expect, "Location: $location");
}

for my $c (@embedded) {
  my ($uri, $expect, $desc) = @$c;
  my $r = Mail::SpamAssassin::Plugin::Redirectors::_extract_embedded_uri(
            Mail::SpamAssassin::URI->new($uri), $embedded_conf);
  if (defined $expect) {
    is($r, $expect, $desc);
  } else {
    ok(!defined $r, $desc);
  }
}

# A url_redirector_params regex may capture a subset of the value, which is how
# an admin digs the target out of a value that wraps it.  The capture is used
# when there is one, and the whole value when there is not.
{
  my $wrapped_conf =
    { url_redirector_params => qr/(?:u)=\d+\|(https?:\/\/.*)/i };
  my $r = Mail::SpamAssassin::Plugin::Redirectors::_extract_embedded_uri(
    Mail::SpamAssassin::URI->new('https://safe.example/?u=12345|https://evil.example/p'),
    $wrapped_conf);
  is($r, 'https://evil.example/p', 'capture group pulls the target out of a wrapper');
}

{
  my $nocap_names =
    { url_redirector_params => qr/(?:u|url)=/i };
  my $r = Mail::SpamAssassin::Plugin::Redirectors::_extract_embedded_uri(
    Mail::SpamAssassin::URI->new('https://safe.example/?u=https://evil.example/p'),
    $nocap_names);
  is($r, 'https://evil.example/p', 'without a capture group the whole value is used');
}

# A url_redirector_params regex with no capture group leaves $1 undefined; the
# extractor must bail rather than fabricate a bare "http://".
{
  my $nocap_conf = { url_redirector_params => qr/(?:r|redirect)=[^&]+/i };
  my $r = Mail::SpamAssassin::Plugin::Redirectors::_extract_embedded_uri(
    Mail::SpamAssassin::URI->new('https://news.example/signup?foo=bar&r=to8ex'),
    $nocap_conf);
  ok(!defined $r, 'no-capture-group param regex yields no embedded uri');
}

# When a configured redirector is fetched but the response is not an HTTP
# redirect (no Location header -- e.g. google.com/url now answers 200 with an
# HTML/JS interstitial), the walker must still fall through to embedded-URI
# extraction and record the target carried in the querystring, instead of
# abandoning the chain. _do_http is mocked to return undef (the no-Location
# case); a real network request is neither made nor needed.
{
  my $conf = {
    url_redirector_params      => qr/(?:q|url|u)=(.*)/i,
    max_redir_urls             => 10,
    max_redir_url_redirections => 10,
    url_skip_redirect_to       => {},
  };
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry(
    $conf, 'www.google.com/url', 'get');

  # Minimal PerMsgStatus stub: just enough for _walk_redirects and
  # _add_redirect_uri. add_uri_detail_list records what the walker adds.
  my %added;
  my $pms = bless {
    conf => $conf,
    uri_detail_list => {},
  }, 'Redir_Test_PMS';
  {
    no warnings 'once';
    *Redir_Test_PMS::add_uri_detail_list = sub {
      my ($self, $uri, $types) = @_;
      $self->{uri_detail_list}{$uri} ||= {};
      $self->{uri_detail_list}{$uri}{types}{$_} = 1 for keys %$types;
      return $uri;
    };
  }

  # Mock _do_http to behave like a 200 interstitial: a matched redirector,
  # but no Location header, so it returns undef.
  no warnings 'redefine';
  local *Mail::SpamAssassin::Plugin::Redirectors::_do_http = sub { return undef };

  my $self = bless { net_disabled => 0 }, 'Mail::SpamAssassin::Plugin::Redirectors';
  my $start = 'https://www.google.com/url?q=https://dest.example/p&source=gmail';
  $self->_walk_redirects($start, {}, $pms, 0, {});

  ok($pms->{redir_url}, 'redirector match sets redir_url even on a non-redirect response');
  ok(exists $pms->{uri_detail_list}{'https://dest.example/p'},
     'embedded target extracted after a non-redirect (200 interstitial) response');
  ok($pms->{uri_detail_list}{'https://dest.example/p'}{types}{redirect},
     'embedded target recorded with the redirect type');
}

# The live LWP branch of _do_http records the final non-redirect status code
# for redir_url_code(), and must distinguish real server statuses from an
# LWP-synthesized 500 (a client-side failure such as a DNS error or timeout,
# which carries Client-Warning: Internal response). Exercised with a stub
# UA/response -- no real network request is made.
{
  no warnings qw(once redefine);

  # Minimal response-method dispatch, keyed on the blessed stub's own fields.
  # is_redirect mirrors LWP: true for a 3xx status (the plugin then follows the
  # Location header instead of entering the non-redirect code-handling block).
  *Redir_Test_Response::is_redirect = sub { $_[0]->{code} =~ /^3\d\d$/ ? 1 : 0 };
  *Redir_Test_Response::code        = sub { $_[0]->{code} };
  *Redir_Test_Response::content     = sub { $_[0]->{content} };
  *Redir_Test_Response::status_line = sub { $_[0]->{code} . ' X' };
  *Redir_Test_Response::header      = sub {
    return $_[0]->{client_warning} if $_[1] ne 'Location';
    return ref $_[0]->{location} ? @{$_[0]->{location}} : $_[0]->{location};
  };
  *Redir_Test_UA::agent             = sub { };

  # Run _walk_redirects against one stubbed response and return the $pms.
  my $run = sub {
    my (%resp) = @_;
    my $conf = {
      url_redirector_params      => qr/(?:q|url|u)=(.*)/i,
      max_redir_urls             => 10,
      max_redir_url_redirections => 10,
      url_skip_redirect_to       => {},
      url_redirector_custom_ua   => {},
      url_redirector_user_agent  => 'test-agent',
      url_redirector_loginfo     => 0,
    };
    Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry(
      $conf, 'www.google.com/url', 'get');
    my $pms = bless { conf => $conf, uri_detail_list => {} }, 'Redir_Test_PMS';
    my $response = bless { %resp }, 'Redir_Test_Response';
    local *Redir_Test_UA::get = sub { $response };
    local *Mail::SpamAssassin::Plugin::Redirectors::_get_lwp_ua =
      sub { bless {}, 'Redir_Test_UA' };
    my $self = bless { net_disabled => 0 }, 'Mail::SpamAssassin::Plugin::Redirectors';
    $self->_walk_redirects(
      'https://www.google.com/url?q=https://dest.example/p&source=gmail',
      {}, $pms, 0, {});
    return $pms;
  };

  # A plain 200 with no meta-refresh is a terminal status (not a redirect) and
  # is cached as the code, so it records redir_url_200 for redir_url_code('200')
  # and short_url_200(); it also still extracts the embedded querystring target.
  my $pms = $run->(code => 200, content => '<html>no refresh</html>',
                   client_warning => undef);
  ok($pms->{redir_url_200},
     'a plain 200 (no meta-refresh) records redir_url_200');
  ok($pms->{uri_detail_list}{'https://dest.example/p'}{types}{redirect},
     '200 interstitial still extracts the embedded querystring target');

  # A genuine server 500 (no Client-Warning) is a real status and is recorded.
  $pms = $run->(code => 500, content => '', client_warning => undef);
  ok($pms->{redir_url_500},
     'a genuine server 500 records redir_url_500');

  # An LWP-synthesized 500 (Client-Warning: Internal response) is a client-side
  # failure, not a status the redirector returned, so it is NOT recorded.
  $pms = $run->(code => 500, content => '', client_warning => 'Internal response');
  ok(!$pms->{redir_url_500},
     'an LWP-synthesized 500 (client-side failure) does not record redir_url_500');

  # A real server 301 (is_redirect true) is followed via its Location header.
  # Its numeric code is NOT recorded: the cache stores the destination URL (not
  # the code), so a cached hit could not reproduce a redir_url_301, and rules
  # must fire identically whether or not the URL was cached.
  # The Location points off the redirector list so the chain terminates.
  $pms = $run->(code => 301, content => '',
                location => 'https://dest.example/final');
  ok($pms->{redir_url_valid},
     'a real server 301 is followed (redir_url_valid set)');
  ok($pms->{uri_detail_list}{'https://dest.example/final'}{types}{redirect},
     'a real server 301 adds its Location target with the redirect type');

  $pms = $run->(code => 301, content => '',
                location => [ 'https://dest.example/1', 'https://dest.example/2' ]);
  is_deeply([ keys %{$pms->{uri_detail_list}} ], [ 'https://dest.example/1' ],
     'the first of two Location headers is followed');

  # A relative target is followed as a URL on the redirector's host.
  $pms = $run->(code => 301, content => '', location => 'final');
  is_deeply([ keys %{$pms->{uri_detail_list}} ], [ 'https://www.google.com/final' ],
     'a relative Location is followed');
  $pms = $run->(code => 200,
                content => '<meta http-equiv="refresh" content="0; url=final">');
  is_deeply([ keys %{$pms->{uri_detail_list}} ], [ 'https://www.google.com/final' ],
     'a relative URL in a meta refresh is followed');

  # A 200 interstitial WITH a meta-refresh is followed to the refresh target.
  # Its code is NOT recorded: the cache stores the destination URL, so a cached
  # hit could not reproduce a redir_url_200, and rules must fire identically
  # whether or not the URL was cached.
  $pms = $run->(code => 200,
                content => '<meta http-equiv="refresh" content="0; url=https://dest.example/p">');
  ok($pms->{redir_url_valid},
     'a meta-refresh 200 is followed to the refresh target (redir_url_valid set)');
  ok(!$pms->{redir_url_200},
     'a meta-refresh 200 does not record redir_url_200 (cached as the destination, not the code)');
}

# clear_url_redirector behavior
{
  my $conf = { url_redirector_params => qr/(?:url|u)=(.*)/i };
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, '.multi.example/tr/cl/', 'get');
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, '.multi.example/tr/click/', 'get');

  Mail::SpamAssassin::Plugin::Redirectors::_clear_redirector_entry($conf, '.multi.example/tr/cl/');
  ok(!Mail::SpamAssassin::Plugin::Redirectors::_lookup_redirector(
       Mail::SpamAssassin::URI->new('https://x.multi.example/tr/cl/a'), $conf),
     'clear removes /tr/cl/ path');
  ok( Mail::SpamAssassin::Plugin::Redirectors::_lookup_redirector(
       Mail::SpamAssassin::URI->new('https://x.multi.example/tr/click/a'), $conf),
     'clear leaves /tr/click/ path');

  Mail::SpamAssassin::Plugin::Redirectors::_clear_redirector_entry($conf, '.multi.example/tr/click/');
  ok(!Mail::SpamAssassin::Plugin::Redirectors::_lookup_redirector(
       Mail::SpamAssassin::URI->new('https://x.multi.example/tr/click/a'), $conf),
     'clear removes last path');
  ok(!exists $conf->{url_redirector_suffix}->{'multi.example'},
     'host entry dropped when paths empty');
}

# clear lowercases the domain (to match how it was stored) but keeps the path
# case-sensitive, so a mixed-case domain with an uppercase path round-trips.
{
  my $conf = {};
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'Clr.Example/FOO', 'head');

  Mail::SpamAssassin::Plugin::Redirectors::_clear_redirector_entry($conf, 'cLR.eXAMPLE/FOO');
  ok(!exists $conf->{url_redirector_exact}->{'clr.example'},
     'clear removes a mixed-case domain regardless of the domain case given');

  # A differently-cased path must NOT clear the entry, since the path is
  # matched case-sensitively.
  Mail::SpamAssassin::Plugin::Redirectors::_add_redirector_entry($conf, 'Clr.Example/FOO', 'head');
  Mail::SpamAssassin::Plugin::Redirectors::_clear_redirector_entry($conf, 'Clr.Example/foo');
  ok(exists $conf->{url_redirector_exact}->{'clr.example'},
     'clear does not remove a path that differs only in case');
}

# spamd saves the configuration once and restores it after each user's
# preferences. A user's change to an existing entry must not reach the
# saved copy. The user lines are parsed with full privileges, so this
# checks the entries, not which settings a user may change.
{
  tstpre("loadplugin Mail::SpamAssassin::Plugin::Redirectors\n");
  tstprefs(q{
url_shortener restore-head.example
url_redirector_selenium restore-sel.example/r
url_redirector_get restore-path.example/a restore-path.example/b
});
  my $sa = create_saobj();
  $sa->init(1);
  my %saved;
  $sa->copy_config(undef, \%saved);
  {
    local $SIG{__WARN__} = sub {};  # changing an entry's method warns
    $sa->{conf}->parse_rules(q{
url_redirector_selenium restore-head.example
url_redirector restore-sel.example
clear_url_redirector restore-path.example/a
});
  }
  $sa->copy_config(\%saved, undef);

  my $e = $sa->{conf}->{url_redirector_exact};
  is($e->{'restore-head.example'}->{method}, 'head',
     'restore undoes a changed method');
  is($e->{'restore-sel.example'}->{method}, 'selenium',
     'restore undoes a changed method on a path entry');
  is(join(',', @{$e->{'restore-sel.example'}->{paths}}), '/r',
     'restore undoes an added path');
  is(join(',', @{$e->{'restore-path.example'}->{paths}}), '/a,/b',
     'restore undoes a cleared path');
  $sa->finish();
}

# Every setting the plugin registers is an administrator setting.
{
  package RedirectorsMatchParser;
  sub new { bless { cmds => [] }, shift }
  sub register_commands { push @{ $_[0]{cmds} }, @{ $_[1] } }
}
{
  my $parser = RedirectorsMatchParser->new;
  Mail::SpamAssassin::Plugin::Redirectors::set_config(undef, { parser => $parser });
  my @cmds = @{ $parser->{cmds} };
  ok(@cmds > 0, 'the plugin registers its settings');
  is_deeply([ map { $_->{setting} } grep { !$_->{is_admin} } @cmds ], [],
            'every Redirectors setting is is_admin');
}

# spamd reads a user's preferences in scores-only mode, which refuses
# administrator settings.
{
  tstpre("loadplugin Mail::SpamAssassin::Plugin::Redirectors\n");
  tstprefs(q{
url_redirector admin-head.example
url_redirector_selenium admin-sel.example
});
  my $sa = create_saobj();
  $sa->init(1);
  my $user_prefs = "$workdir/redirectors_user_prefs";
  open(my $fh, '>', $user_prefs) or die "open $user_prefs: $!";
  print $fh "required_score 7.5\n",
            "url_redirector user-head.example\n",
            "url_redirector_selenium user-sel.example\n",
            "clear_url_redirector admin-head.example\n";
  close $fh;
  $sa->read_scoreonly_config($user_prefs);
  my $e = $sa->{conf}->{url_redirector_exact};
  is($sa->{conf}->{required_score}, '7.5', 'user preferences: an ordinary setting applies');
  ok(!$e->{'user-head.example'} && !$e->{'user-sel.example'},
     'user preferences: redirector entries are refused');
  ok($e->{'admin-head.example'} && $e->{'admin-sel.example'},
     'user preferences: clear_url_redirector is refused');
  $sa->finish();
}

# url_redirector_selenium_resource takes exact host names, and its hosts
# are not redirectors.
{
  tstpre("loadplugin Mail::SpamAssassin::Plugin::Redirectors\n");
  # The shipped rules list resource hosts of their own.
  tstprefs("clear_url_redirector_selenium_resource\nurl_redirector_selenium sel.example\n");
  my $sa = create_saobj();
  $sa->init(1);
  my $conf = $sa->{conf};
  my $res = sub { join(',', sort keys %{ $conf->{url_redirector_selenium_resource} || {} }) };
  ok(Mail::SpamAssassin::Plugin::Redirectors->can('has_url_redirector_selenium_resource'),
     'url_redirector_selenium_resource has a has_ sub');
  for my $bad ('192.0.2.1', '0x7f.1', 'localhost', 'x.localhost', '.cdn.example',
               'cdn.example/lib', '[2001:db8::1]', 'cdn.example 192.0.2.1') {
    my $errors = $conf->{errors};
    $conf->parse_rules("url_redirector_selenium_resource $bad\n");
    ok($conf->{errors} > $errors && $res->() eq '',
       "url_redirector_selenium_resource refuses '$bad'");
  }
  my $errors = $conf->{errors};
  $conf->parse_rules("url_redirector_selenium_resource CDN.Example other.example third.example\n");
  ok($conf->{errors} == $errors && $res->() eq 'cdn.example,other.example,third.example',
     'url_redirector_selenium_resource takes host names, in lower case');
  ok(!Mail::SpamAssassin::Plugin::Redirectors::_lookup_redirector(
       Mail::SpamAssassin::URI->new('http://cdn.example/x'), $conf),
     'a url_redirector_selenium_resource host is not a redirector');
  $conf->parse_rules("clear_url_redirector_selenium_resource Other.Example\n");
  is($res->(), 'cdn.example,third.example',
     'clear_url_redirector_selenium_resource removes a named host');
  $conf->parse_rules("clear_url_redirector_selenium_resource\n");
  is($res->(), '', 'clear_url_redirector_selenium_resource with no host removes them all');
  $sa->finish();
}

# A custom user agent keeps its spaces (bug 8672).
{
  tstpre("loadplugin Mail::SpamAssassin::Plugin::Redirectors\n");
  tstprefs(q{
url_redirector_custom_user_agent Ua.example Mozilla/5.0 (X11; Linux  x86_64)
url_shortener_custom_user_agent short.example curl/8.6.0
});
  my $sa = create_saobj();
  $sa->init(1);
  my $custom_ua = $sa->{conf}->{url_redirector_custom_ua};
  is($custom_ua->{'ua.example'}, 'Mozilla/5.0 (X11; Linux  x86_64)',
     'url_redirector_custom_user_agent keeps the spaces');
  is($custom_ua->{'short.example'}, 'curl/8.6.0',
     'url_shortener_custom_user_agent sets the same');
  $sa->finish();
}
