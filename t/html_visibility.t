#!/usr/bin/perl -T
use strict;
use warnings;
use lib '.'; use lib 't';
use SATest; sa_t_init("html_visibility");
use Mail::SpamAssassin::HTML;
use Test::More;

my @tests = (
    {
        html               => '<div style="background-color: transparent">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="color: inherit">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="color: foo">X</div>',
        visibility         => 'visible',
        font_invalid_color => 1,
    },
    {
        html               => '<div style="color: transparent">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="color: transparent;background-color: red">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style=" BACKGROUND-COLOR: RED ; COLOR: TRANSPARENT ">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="background: 60px 60px, 0 0, 30px 30px, red;color: transparent">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => q{<div style="background: url('../../media/examples/lizard.png'), red;color: transparent">X</div>},
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => q{<div style='background: url("../../media/examples/lizard.png"), linear-gradient(rgba(0, 0, 255, 0.5), rgba(255, 255, 0, 0.5)), 60px 60px, 0 0, 30px 30px, red;color: transparent'>X</div>},
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="background-color: transparent;color: transparent">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="background-color: #ffffff;color: rgba(0,0,0,0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="background-color: papayawhip;color: lightgoldenrodyellow">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="color: red !important">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="display: none !important">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="DISPLAY: NONE !IMPORTANT">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="visibility: hidden">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<font size="1">X</font>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<font color="white">X</font>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<font style="display: none">X</font>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<font style="color: transparent">X</font>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        # CSS takes precedence over HTML attributes
        html               => '<font color="red" style="color: transparent">X</font>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        # CSS takes precedence regardless of attribute order
        html               => '<font style="color: red" color="transparent">X</font>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<body bgcolor="black">X</body>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        # CSS takes precedence over HTML attributes
        html               => '<body bgcolor="black" style="background-color: white">X</body>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<strong style="display: none;">X</strong>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<em style="display: none;">X</em>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<b style="display: none;">X</b>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<i style="display: none;">X</i>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<big style="display: none;">X</big>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<small style="display: none;">X</small>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<sup style="display: none;">X</sup>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<sub style="display: none;">X</sub>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="font-size: 0px;">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="font-size: 0">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="font-size: 1 em;">X</span>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="font-size: 10pt;">X</span>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="font-size: 1pt;">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="font-size: 10%;">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="font-size: 0"><span style="font-size: initial">X</span></div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="color: currentColor;">X</span>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="background-color: currentColor;">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="background: currentColor;">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="background-color: currentColor; color: red">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<span style="color: red; background: currentColor">X</span>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="color: white; background-color: currentColor"><span style="color: black">X</span></div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scale(0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scale(0, 1)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scale(1, 0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scaleX(0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scaleY(0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="TRANSFORM: SCALE(0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scale(0.0)">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scale(1)">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="transform: scale(0.5)">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="position: absolute; left: -9999px">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="position:absolute;left:-9999px">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="POSITION: ABSOLUTE; LEFT: -9999PX">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="position: fixed; top: -9999px">X</div>',
        visibility         => 'invisible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="position: absolute; left: -50px">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="position: absolute; left: 50px">X</div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
    {
        html               => '<div style="left: -9999px"><span style="position: absolute; left: 0">X</span></div>',
        visibility         => 'visible',
        font_invalid_color => 0,
    },
);

plan tests => scalar(@tests) * 2 + 1;

foreach my $test (@tests) {
    my $html = $test->{html};

    my $html_obj = Mail::SpamAssassin::HTML->new(0,0, debug => 'message');
    $html_obj->parse($html);

    my $visible_text = $html_obj->get_rendered_text(invisible => 0);
    my $invisible_text = $html_obj->get_rendered_text(invisible => 1);

    my $visibility =
        ($visible_text =~ /\S/ ? 'visible' : '') .
        ($invisible_text =~ /\S/ ? 'invisible' : '');

    is($visibility, $test->{visibility}, $html);

    my $font_invalid_color = $html_obj->{results}->{font_invalid_color} // 0;

    is($font_invalid_color, $test->{font_invalid_color}, $html);
}

# &nbsp; is not text with low contrast
my $html_obj = Mail::SpamAssassin::HTML->new(1,1);
$html_obj->parse('<p>X</p><p style="color:#ffffff">&nbsp;</p>');
is($html_obj->{results}->{font_low_contrast}, undef, 'no low contrast for &nbsp;');

