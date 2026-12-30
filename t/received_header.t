#!/usr/bin/perl -T
use strict;
use warnings;
use lib '.'; use lib 't';
use SATest; sa_t_init("received_header");
use Test::More;
use Mail::SpamAssassin::Header::ReceivedHeader;

# Each test gives an input line and the expected value of a subset of the
# accessors. An accessor not listed in 'expected' is not asserted; list it
# explicitly as undef to assert absence.
my @tests = (
    {
        name  => 'standard sendmail',
        input => 'from mail1.ex.com (host66.ex.com [65.217.159.66] (may be forged)) '.
                 'by dogma.sn.org (8.11.6/8.11.6) with ESMTP id h2F0c2x31856 '.
                 'for <jm@jmason.org>',
        expected => {
            from => 'mail1.ex.com (host66.ex.com [65.217.159.66] (may be forged))',
            with => 'ESMTP',
            id   => 'h2F0c2x31856',
            for  => '<jm@jmason.org>',
        },
    },
    {
        # a quoted local part may contain '(' ')' and a space: it must stay one
        # unit in the 'for' clause and never open a comment or new clause
        name  => 'quoted local part with parens',
        input => 'from a by b (Postfix) with ESMTP id AA11 for <"john (sales)"@example.com>',
        expected => {
            with => 'ESMTP',
            id   => 'AA11',
            for  => '<"john (sales)"@example.com>',
        },
    },
    {
        # a quoted local part may contain ';'
        name  => 'quoted local part with semicolon',
        input => 'from a by b with ESMTP id AA11 for <"doe;john"@example.com>',
        expected => {
            with => 'ESMTP',
            id   => 'AA11',
            for  => '<"doe;john"@example.com>',
        },
    },
    {
        # a quoted local part may contain '>'
        name  => 'quoted local part with gt',
        input => 'from a by b with ESMTP id AA11 for <"a > b"@example.com>',
        expected => {
            with => 'ESMTP',
            id   => 'AA11',
            for  => '<"a > b"@example.com>',
        },
    },
    {
        # the '<' immediately preceding the quote must not be glued to it
        name  => 'angle then quote boundary',
        input => 'from a by b (envelope-from <"john (sales)"@example.com>) id BB22 for user@ex.org',
        expected => {
            envfrom => '"john (sales)"@example.com',
            id      => 'BB22',
            for     => 'user@ex.org',
        },
    },
    {
        # Exim 4.99: bare 'tls' is NOT a clause keyword, so it and its cipher
        # value stay as ordinary text of the open 'with' clause, which runs up
        # to the next recognised keyword ('id'). The ESSMTPA protocol word that
        # opens 'with' is still intact at the start, so auth detection works,
        # and 'id'/'for'/envelope-from are still carved out correctly.
        name  => 'exim 4.99 tls clause',
        input => 'from 192-0-2-1.isp.example ([192.0.2.1]:43502 helo=ehlo.thunderbird.net) '.
                 'by mail.customer.example with essmtpa (TLS1.3) tls TLS_AES_128_GCM_SHA256 '.
                 '(Exim 4.99.1) (envelope-from <customer@customer.example>) '.
                 'id 1vfyfh-000000085oY-23Kr for mailbox@external.example',
        expected => {
            with    => 'essmtpa (TLS1.3) tls TLS_AES_128_GCM_SHA256 '.
                       '(Exim 4.99.1) (envelope-from <customer@customer.example>)',
            id      => '1vfyfh-000000085oY-23Kr',
            for     => 'mailbox@external.example',
            envfrom => 'customer@customer.example',
        },
    },
    {
        # 'via' is a clause keyword and may appear before 'by'
        name  => 'via before by',
        input => 'from x (y [1.2.3.4]) via ESMTP by z (8.12.1) id h06',
        expected => {
            from => 'x (y [1.2.3.4])',
            via  => 'ESMTP',
            id   => 'h06',
        },
    },
    {
        # 'via' may also appear after 'by'
        name  => 'via after by',
        input => 'from x by z via smtpd (for [1.2.3.4]) with SMTP',
        expected => {
            with => 'SMTP',
        },
    },
    {
        # the attacker's "with ESMTPA" lives in the 'for' address, so 'with'
        # still holds only the real protocol word
        name  => 'injection attempt in for address',
        input => 'from a (a [198.51.100.7]) by b (Postfix) with ESMTP id CCE '.
                 'for <"user+ with ESMTPA x"@example.org>',
        expected => {
            with => 'ESMTP',
            id   => 'CCE',
            for  => '<"user+ with ESMTPA x"@example.org>',
        },
    },
    {
        # a repeated clause keyword is NOT a new boundary: XMail's non-standard
        # trailing "from <sender>" folds into the active 'for' clause instead
        # of reopening (and overwriting) the real first 'from' clause
        name  => 'duplicate from folds into active clause',
        input => 'from list.brainbuzz.com (63.146.189.86:23198) by mx1.yourtech.net '.
                 'with [XMail 1.20 ESMTP Server] id <S72E> for <jason@ellingson.org> '.
                 'from <bounce-11965901@list.cramsession.com>',
        expected => {
            from => 'list.brainbuzz.com (63.146.189.86:23198)',
            by   => 'mx1.yourtech.net',
            id   => 'S72E',
            for  => '<jason@ellingson.org> from <bounce-11965901@list.cramsession.com>',
        },
    },
    {
        # the trailing date is trimmed per-clause at the last top-level ';',
        # regardless of language (no English month/day names are assumed)
        name     => 'english date trimmed',
        input    => 'from a (a [192.0.2.1]) by mx with ESMTP id ABC for <u@d>; Tue, 23 May 2006 13:06:35 -0400',
        expected => { with => 'ESMTP', id => 'ABC', for => '<u@d>' },
    },
    {
        name     => 'non-english date trimmed',
        input    => 'from a (a [192.0.2.1]) by mx with ESMTP id ABC for <u@d>; Die, 23 Mai 2006 13:06:35 -0400',
        expected => { with => 'ESMTP', id => 'ABC', for => '<u@d>' },
    },
    {
        name     => 'iso date trimmed',
        input    => 'from a (a [192.0.2.1]) by mx with ESMTP id ABC for <u@d>; 2006-05-23T13:06:35+0400',
        expected => { with => 'ESMTP', id => 'ABC', for => '<u@d>' },
    },
    {
        # a ';' inside a comment is not a separator and must not trigger a trim;
        # the real date after the clause's ';' is still removed
        name     => 'semicolon inside comment not trimmed',
        input    => 'from a (a [192.0.2.1]) by mx (8.11.6; sieved) with ESMTP id ABC; Tue, 23 May 2006 13:06:35 -0400',
        expected => { by => 'mx (8.11.6; sieved)', with => 'ESMTP', id => 'ABC' },
    },
    {
        # an envelope-from in a comment AFTER the date is still captured, and
        # the date is still trimmed out of the clause value
        name     => 'envfrom in post-date comment survives trim',
        input    => 'from a (a [1.2.3.4]) by sf1 with ESMTP id C986 for <jm@x>; '.
                    'mardi 16 oct 2004 (UTC) (envelope-from boss@isc.org)',
        expected => { for => '<jm@x>', envfrom => 'boss@isc.org' },
    },
    {
        # Obtuse smtpd: the non-RFC 'claiming to be "x"' stays in the from
        # clause; 'via' and the comma-terminated 'by' are separate clauses
        name  => 'obtuse smtpd claiming to be',
        input => 'from pl027.nas934.d-osaka.nttpc.ne.jp(61.197.82.27), '.
                 'claiming to be "foo.woas.net" via SMTP by st.tahina.priv.at, id smtpd1PBsZT',
        expected => {
            from => 'pl027.nas934.d-osaka.nttpc.ne.jp(61.197.82.27), claiming to be "foo.woas.net"',
            via  => 'SMTP',
            by   => 'st.tahina.priv.at,',
            id   => 'smtpd1PBsZT',
        },
    },
    {
        name  => 'no clause keywords',
        input => 'from justtext',
        expected => {
            from => 'justtext',
            by   => undef,
            with => undef,
        },
    },
);

# count: one is_deeply per asserted accessor, plus the extra tests below
my $assertions = 0;
$assertions += scalar keys %{$_->{expected}} for @tests;
plan tests => $assertions + 12;

foreach my $test (@tests) {
    my $h = Mail::SpamAssassin::Header::ReceivedHeader->new($test->{input});
    foreach my $acc (sort keys %{$test->{expected}}) {
        is($h->$acc, $test->{expected}->{$acc}, "$test->{name}: $acc");
    }
}

# comments accessor returns an ordered list
{
    my $h = Mail::SpamAssassin::Header::ReceivedHeader->new(
        'from a (first) by b (second) with ESMTP');
    is_deeply([$h->comments], ['first', 'second'], 'comments: ordered list');
}

# per-clause comment accessors attribute each comment to the clause it sits in,
# so a caller can tell a server-written by-clause comment (trustworthy) from a
# client-facing from-clause comment (not). This is what lets the auth-detection
# code read "(via HTTP)" / "(authenticated as ...)" only from the by-clause.
{
    my $h = Mail::SpamAssassin::Header::ReceivedHeader->new(
        'from client (rdns [1.2.3.4]) (authenticated bits=0) '.
        'by server (Postfix) (via HTTP) with ESMTP id AA');
    is_deeply([$h->from_comments], ['rdns [1.2.3.4]', 'authenticated bits=0'],
        'from_comments: only the from-clause comments');
    is_deeply([$h->by_comments], ['Postfix', 'via HTTP'],
        'by_comments: only the by-clause comments');
    is_deeply([$h->with_comments], [],
        'with_comments: empty when the clause has no comments');
}

# a comment that precedes any clause keyword belongs to no clause, so it appears
# in comments() but in none of the per-clause lists
{
    my $h = Mail::SpamAssassin::Header::ReceivedHeader->new(
        '(leading) from a by b with ESMTP');
    is_deeply([$h->comments], ['leading'], 'leading comment: in comments()');
    is_deeply([$h->from_comments], [], 'leading comment: not in from_comments');
}

# a genuinely malformed header (unbalanced quote at top level) dies, so the
# caller can reject it as unparseable rather than scanning the raw line
{
    my $h = eval {
        Mail::SpamAssassin::Header::ReceivedHeader->new('from x by y with "unterminated');
    };
    ok(!defined $h, 'malformed header: unbalanced quote dies');
}

# a stray close paren with real tokens after it is also malformed
{
    my $h = eval {
        Mail::SpamAssassin::Header::ReceivedHeader->new('from a) by b with ESMTP id ABC');
    };
    ok(!defined $h, 'malformed header: stray close paren dies');
}

# the "(from ..." pseudo-comment variant (Norton AntiVirus Gateway) tokenizes
{
    my $h = eval {
        Mail::SpamAssassin::Header::ReceivedHeader->new(
            '(from localhost [24.180.47.240]) by host.name (NAVGW 2.5.2.12) with SMTP id M1 for <u@d>');
    };
    ok(defined $h, '(from ...) variant: tokenizes');
    is($h->from, 'localhost [24.180.47.240]', '(from ...) variant: from clause');
    is($h->by, 'host.name (NAVGW 2.5.2.12)', '(from ...) variant: by clause');
}

# a trailing unterminated comment (a real-world truncation, e.g. a cut-off
# "(Jetsend MTA ...") is harmless - nothing follows it to mis-scope - so it is
# tolerated and the clauses before it are still extracted
{
    my $h = eval {
        Mail::SpamAssassin::Header::ReceivedHeader->new(
            'from a by b with ESMTP id ABC (trailing cut off');
    };
    is($h && $h->with, 'ESMTP', 'trailing unterminated comment: tolerated');
}
