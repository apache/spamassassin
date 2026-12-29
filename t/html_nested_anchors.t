#!/usr/bin/perl -T
use strict;
use warnings;
use lib '.'; use lib 't';
use SATest; sa_t_init("html_nested_anchors");
use Mail::SpamAssassin::HTML;
use Test::More;

my @tests = (
    {
        html => '<a href="#one">foo<a href="#two">bar</a>baz</a>',
        uris => {
            '#one' => {
                types       => { 'a' => 1 },
                anchor_text => ['foobarbaz'],
            },
            '#two' => {
                types       => { 'a' => 1 },
                anchor_text => ['bar'],
            }
        }
    },
    {
        html => '<a href="#one">foo<a href="#one">bar</a>baz</a>',
        uris => {
            '#one' => {
                types       => { 'a' => 1 },
                anchor_text => ['foobarbaz', 'bar'],
            },
        }
    },
    {
        html => '<a href="#one">foo&nbsp;bar</a>',
        uris => {
            '#one' => {
                types       => { 'a' => 1 },
                anchor_text => ['foo bar'],
            },
        }
    },
    {
        html => ('<a href="#one">' x 10) . '<a href="#two">foo</a>',
        uris => {
            '#one' => {
                types       => { 'a' => 1 },
                anchor_text => ['', ('foo') x 9],
            },
            '#two' => {
                types       => { 'a' => 1 },
                anchor_text => ['foo'],
            },
        }
    },
);

plan tests => scalar(@tests) + 8;

foreach my $test (@tests) {
    my $html = $test->{html};

    my $html_obj = Mail::SpamAssassin::HTML->new(0, 0);
    $html_obj->parse($html);

    my $uris = $html_obj->{results}->{uri_detail};
    is_deeply($uris, $test->{uris}, "URI details match for HTML: $html");

}

# HTML::Parser parses the rest of the text again for each of these start tags
# that has no end tag.  Only the first ten keep their name.
foreach my $tag (qw(title style script)) {
    my $text = Mail::SpamAssassin::HTML::limit_unclosed_tags(
        "<$tag>a</$tag>" x 20 . "<$tag>b" x 20 . "</$tag");
    is(() = $text =~ /<$tag>a/g, 20, "closed $tag tags stay");
    is(() = $text =~ /<$tag>b/g, 10, "unclosed $tag tags are limited");
}
is(Mail::SpamAssassin::HTML::limit_unclosed_tags("<style>" x 10 . "<style-x><style onload=a>"),
   "<style>" x 10 . "<style-x><style- onload=a>", "attributes stay");

# the parser gets the limited text
my $html = Mail::SpamAssassin::HTML->new(0, 1);
$html->parse("<title>x" x 20);
is(scalar @{$html->{title}}, 10, "titles are limited");
