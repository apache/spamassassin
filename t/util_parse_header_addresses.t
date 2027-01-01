#!/usr/bin/perl -T
use utf8;
use open qw( :std :encoding(UTF-8) );
use lib '.'; use lib 't';
use SATest; sa_t_init("util_parse_header_addresses");
use Test::More;

use strict;
require Mail::SpamAssassin::Util;

use constant HAS_IDN => eval { require Net::LibIDN; };
use constant HAS_IDN2 => eval { require Net::LibIDN2; };

plan skip_all => "Net::LibIDN or Net::LibIDN2 is required for this test to pass" unless (HAS_IDN || HAS_IDN2);

my @data = (
    {
        in  => 'companyname <"no reply"@example.com>',
        out => [
            {
                'phrase'  => 'companyname',
                'user'    => '"no reply"',
                'host'    => 'example.com',
                'address' => '"no reply"@example.com',
                'comment' => undef,
                'invalid' => 0
            }
        ],
    },
    {
        in  => 'companyname <no reply@example.com>',
        out => [
            {
                'phrase'  => 'companyname',
                'user'    => 'no reply',
                'host'    => 'example.com',
                'address' => 'no reply@example.com',
                'comment' => undef,
                'invalid' => 1
            }
        ],
    },
    {
        in  => 'Support <support@foo.com_bar.com>',
        out => [
            {
                'phrase'  => 'Support',
                'user'    => 'support',
                'host'    => 'foo.com_bar.com',
                'address' => 'support@foo.com_bar.com',
                'comment' => undef,
                'invalid' => 1
            }
        ],
    },
    {
        in  => 'user@example.みんな',
        out => [
            {
                'phrase'  => undef,
                'user'    => 'user',
                'host'    => 'example.みんな',
                'address' => 'user@example.みんな',
                'comment' => undef,
                'invalid' => 0
            }
        ],
    },
    {
        in  => 'John Doe <jdoe@example.com> (Support Team)',
        out => [
            {
                'phrase'  => 'John Doe',
                'user'    => 'jdoe',
                'host'    => 'example.com',
                'address' => 'jdoe@example.com',
                'comment' => 'Support Team',
                'invalid' => 0
            }
        ],
    },
    {
        in  => 'Alice <alice@example.com>, Bob <bob@example.org>',
        out => [
            {
                'phrase'  => 'Alice',
                'user'    => 'alice',
                'host'    => 'example.com',
                'address' => 'alice@example.com',
                'comment' => undef,
                'invalid' => 0
            },
            {
                'phrase'  => 'Bob',
                'user'    => 'bob',
                'host'    => 'example.org',
                'address' => 'bob@example.org',
                'comment' => undef,
                'invalid' => 0
            }
        ],
    },
    {
        in  => 'Root User <root>',
        out => [
            {
                'phrase'  => 'Root User',
                'user'    => 'root',
                'host'    => undef,
                'address' => 'root',
                'comment' => undef,
                'invalid' => 1
            }
        ],
    },
    {
        in  => 'Invalid <user@domain..com>',
        out => [
            {
                'phrase'  => 'Invalid',
                'user'    => 'user',
                'host'    => 'domain..com',
                'address' => 'user@domain..com',
                'comment' => undef,
                'invalid' => 1
            }
        ],
    },
    {
        in  => '<invalid@address>',
        out => [
            {
                'phrase'  => undef,
                'user'    => 'invalid',
                'host'    => 'address',
                'address' => 'invalid@address',
                'comment' => undef,
                'invalid' => 1
            }
        ],
    },
);

# an empty entry after a comma without a space
push @data, {
    in  => 'Al <al@example.net>,<>',
    out => [
        {
            'phrase'  => 'Al',
            'user'    => 'al',
            'host'    => 'example.net',
            'address' => 'al@example.net',
            'comment' => undef,
            'invalid' => 0
        }
    ],
},
# an address after a name without one is kept
{
    in  => '<al@example.net>,<>, Foo Bar, <x@example.org>',
    out => [
        {
            'phrase'  => undef,
            'user'    => 'al',
            'host'    => 'example.net',
            'address' => 'al@example.net',
            'comment' => undef,
            'invalid' => 0
        },
        {
            'phrase'  => 'Foo Bar',
            'user'    => undef,
            'host'    => undef,
            'address' => undef,
            'comment' => undef,
            'invalid' => 1
        },
        {
            'phrase'  => undef,
            'user'    => 'x',
            'host'    => 'example.org',
            'address' => 'x@example.org',
            'comment' => undef,
            'invalid' => 0
        }
    ],
};

# an "@" in quotes belongs to the user and is replaced
push @data, {
    in  => 'Al <"al@example.net"@example.com>',
    out => [
        {
            'phrase'  => 'Al',
            'user'    => 'al_example.net',
            'host'    => 'example.com',
            'address' => 'al_example.net@example.com',
            'comment' => undef,
            'invalid' => 0
        }
    ],
},
{
    in  => 'Al <"al@example.net b"@example.com>',
    out => [
        {
            'phrase'  => undef,
            'user'    => '"al_example.net b"',
            'host'    => 'example.com',
            'address' => '"al_example.net b"@example.com',
            'comment' => undef,
            'invalid' => ''
        }
    ],
},
# a folded field
{
    in  => qq{"al\@example.net\n b"\@example.com},
    out => [
        {
            'phrase'  => undef,
            'user'    => '"al_example.net b"',
            'host'    => 'example.com',
            'address' => '"al_example.net b"@example.com',
            'comment' => undef,
            'invalid' => 0
        }
    ],
},
# an obsolete route is not part of the address
{
    in  => 'Al <@example.net,@example.org:al@example.com>',
    out => [
        {
            'phrase'  => 'Al',
            'user'    => 'al',
            'host'    => 'example.com',
            'address' => 'al@example.com',
            'comment' => undef,
            'invalid' => 0
        }
    ],
},
{
    in  => '<@example.net:al@example.com>,<>',
    out => [
        {
            'phrase'  => undef,
            'user'    => 'al',
            'host'    => 'example.com',
            'address' => 'al@example.com',
            'comment' => undef,
            'invalid' => 0
        }
    ],
};

# the same with Email::Address::XS
push @data, {
    in  => 'b@example.org,,"al@example.net"@example.com',
    out => [
        {
            'phrase'  => undef,
            'user'    => 'b',
            'host'    => 'example.org',
            'address' => 'b@example.org',
            'comment' => undef,
            'invalid' => ''
        },
        {
            'phrase'  => undef,
            'user'    => 'al_example.net',
            'host'    => 'example.com',
            'address' => 'al_example.net@example.com',
            'comment' => undef,
            'invalid' => ''
        }
    ],
},
# an invalid address stays invalid
{
    in  => 'b@example.org,,"al@example.net"@example.com"',
    out => [
        {
            'phrase'  => undef,
            'user'    => 'b',
            'host'    => 'example.org',
            'address' => 'b@example.org',
            'comment' => undef,
            'invalid' => ''
        },
        {
            'phrase'  => undef,
            'user'    => 'al_example.net',
            'host'    => 'example.com',
            'address' => 'al_example.net@example.com',
            'comment' => undef,
            # Email::Address::XS 1.05 and later
            'invalid' => $Email::Address::XS::VERSION >= 1.05 ? 1 : ''
        }
    ],
} if $Mail::SpamAssassin::Util::email_address_xs;

plan tests => scalar @data;

foreach my $test (@data) {
    my $in = $test->{in};
    my $out = $test->{out};

    my @addresses = Mail::SpamAssassin::Util::parse_header_addresses($in);

    is_deeply(\@addresses, $out, "parse_header_addresses('$in')");
}

