# <@LICENSE>
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to you under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at:
# 
#     http://www.apache.org/licenses/LICENSE-2.0
# 
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# </@LICENSE>

=head1 NAME

Mail::SpamAssassin::Message::Node - decode, render, and make available MIME message parts

=head1 DESCRIPTION

This module will encapsulate an email message and allow access to
the various MIME message parts.

=head1 PUBLIC METHODS

=over 4

=cut

package Mail::SpamAssassin::Message::Node;

use strict;
use warnings;
use re 'taint';

use Encode qw();
use Mail::SpamAssassin;
use Mail::SpamAssassin::Constants qw(:sa);
use Mail::SpamAssassin::HTML;
use Mail::SpamAssassin::Logger;

# maximum number of header fields stored per MIME part
use constant MAX_HEADER_FIELDS => 5000;
# fields still stored beyond MAX_HEADER_FIELDS (at most this many of each)
use constant MAX_ESSENTIAL_HEADER_FIELDS => 20;
our %ESSENTIAL_HEADERS = map { $_ => 1 } qw(
  content-type content-transfer-encoding content-disposition mime-version
  from sender reply-to to cc subject date message-id return-path
  list-id list-unsubscribe dkim-signature authentication-results
);

our($enc_utf8, $enc_w1252, $have_encode_detector);
BEGIN {
  $enc_utf8  = Encode::find_encoding('UTF-8');
  $enc_w1252 = Encode::find_encoding('Windows-1252');
  eval { require Encode::Detect::Detector }
    and do { $have_encode_detector = 1 };
};

# Map of file extensions to MIME types
my %file_type_map = (
    '7z'    => 'application/x-7z-compressed',
    'bmp'   => 'image/bmp',
    'bz2'   => 'application/x-bzip2',
    'doc'   => 'application/msword',
    'docm'  => 'application/vnd.ms-word.document.macroEnabled.12',
    'docx'  => 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'dotm'  => 'application/vnd.ms-word.template.macroEnabled.12',
    'dotx'  => 'application/vnd.openxmlformats-officedocument.wordprocessingml.template',
    'eml'   => 'message/rfc822',
    'gif'   => 'image/gif',
    'gz'    => 'application/gzip',
    'heic'  => 'image/heic',
    'heif'  => 'image/heif',
    'hta'   => 'text/html',
    'htm'   => 'text/html',
    'html'  => 'text/html',
    'ics'   => 'text/calendar',
    'jfif'  => 'image/jpeg',
    'jpeg'  => 'image/jpeg',
    'jpg'   => 'image/jpeg',
    'js'    => 'text/javascript',
    'odp'   => 'application/vnd.oasis.opendocument.presentation',
    'ods'   => 'application/vnd.oasis.opendocument.spreadsheet',
    'odt'   => 'application/vnd.oasis.opendocument.text',
    'ofd'   => 'application/ofd',
    'pdf'   => 'application/pdf',
    'pkpass' => 'application/vnd.apple.pkpass',
    'png'   => 'image/png',
    'potm'  => 'application/vnd.ms-powerpoint.template.macroEnabled.12',
    'potx'  => 'application/vnd.openxmlformats-officedocument.presentationml.template',
    'ppsm'  => 'application/vnd.ms-powerpoint.slideshow.macroEnabled.12',
    'ppsx'  => 'application/vnd.openxmlformats-officedocument.presentationml.slideshow',
    'ppt'   => 'application/vnd.ms-powerpoint',
    'pptm'  => 'application/vnd.ms-powerpoint.presentation.macroEnabled.12',
    'pptx'  => 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'rar'   => 'application/vnd.rar',
    'shtml' => 'text/html',
    'svg'   => 'image/svg+xml',
    'tar'   => 'application/x-tar',
    'tbz'   => 'application/x-bzip2',
    'tgz'   => 'application/gzip',
    'tif'   => 'image/tiff',
    'tiff'  => 'image/tiff',
    'txt'   => 'text/plain',
    'vbe'   => 'text/vbscript',
    'vbs'   => 'text/vbscript',
    'webp'  => 'image/webp',
    'xls'   => 'application/vnd.ms-excel',
    'xlsb'  => 'application/vnd.ms-excel.sheet.binary.macroEnabled.12',
    'xlsm'  => 'application/vnd.ms-excel.sheet.macroEnabled.12',
    'xlsx'  => 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'xltm'  => 'application/vnd.ms-excel.template.macroEnabled.12',
    'xltx'  => 'application/vnd.openxmlformats-officedocument.spreadsheetml.template',
    'zip'   => 'application/zip',
);

# Map of MIME type aliases
my %mime_type_map = (
    'text/x-amp-html'            => 'text/html',
    # iCalendar: text/calendar is canonical (the ICS handler's type).
    'application/ics'            => 'text/calendar',
    'text/x-vcalendar'           => 'text/calendar',
    # PDF
    'application/x-pdf'          => 'application/pdf',
    'application/acrobat'        => 'application/pdf',
    'text/pdf'                   => 'application/pdf',
    'text/x-pdf'                 => 'application/pdf',
    # JavaScript: text/javascript is canonical (a Script handler type).
    'application/javascript'     => 'text/javascript',
    'application/x-javascript'   => 'text/javascript',
    'application/ecmascript'     => 'text/javascript',
    'application/x-ecmascript'   => 'text/javascript',
    'text/ecmascript'            => 'text/javascript',
    'text/javascript1.0'         => 'text/javascript',
    'text/javascript1.1'         => 'text/javascript',
    'text/javascript1.2'         => 'text/javascript',
    'text/jscript'               => 'text/javascript',
    'text/livescript'            => 'text/javascript',
    'text/x-javascript'          => 'text/javascript',
    'text/x-ecmascript'          => 'text/javascript',
    # VBScript: text/vbscript is canonical (a Script handler type).
    'application/vbscript'       => 'text/vbscript',
    'application/x-vbscript'     => 'text/vbscript',
    'application/x-vbs'          => 'text/vbscript',
    'text/x-vbscript'            => 'text/vbscript',
    'text/vbs'                   => 'text/vbscript',
    # JSON: application/json is canonical.  JSON-LD and the +json structured
    # types are data, not script; aliasing them keeps a <script type=...> block
    # of this kind out of the Script handler (and ready for a JSON handler).
    'application/ld+json'        => 'application/json',
    'text/json'                  => 'application/json',
    'text/x-json'                => 'application/json',
    # Archive type aliases, normalised to the canonical type each handler
    # registers (application/zip, application/vnd.rar, ...).
    'application/x-zip'              => 'application/zip',
    'application/x-zip-compressed'  => 'application/zip',
    'application/x-rar'             => 'application/vnd.rar',
    'application/x-rar-compressed'  => 'application/vnd.rar',
    'application/x-7z'              => 'application/x-7z-compressed',
    'application/x-gzip'            => 'application/gzip',
    'application/x-gtar'            => 'application/x-tar',
    'application/x-bzip'            => 'application/x-bzip2',
);

# Labels that are a kind of the container their magic bytes identify.  An
# OOXML or ODF document is a zip, so zip magic confirms such a label rather
# than contradicting it, and the part keeps its document type instead of going
# to the archive handler.  That includes the legacy doc, xls and ppt: Office
# opens an OOXML document saved under the old extension, and some software
# produces them.
my %magic_compatible = (
    'application/zip' => { map { $file_type_map{$_} => 1 }
                           qw(doc docm docx dotm dotx odp ods odt ofd pkpass
                              potm potx ppsm ppsx ppt pptm pptx xls xlsb xlsm
                              xlsx xltm xltx) },
);

=item new()

Generates an empty Node object and returns it.  Typically only called
by functions in Message.

=cut

sub new {
  my $class = shift;
  $class = ref($class) || $class;

  my $self = {
    headers		=> {},
    raw_headers		=> {},
    header_order	=> []
  };

  # deal with any parameters
  my($opts) = @_;
  $self->{normalize} = $opts->{'normalize'} || 0;

  bless($self,$class);
  $self;
}

=item find_parts()

Used to search the tree for specific MIME parts.  An array of matching
Node objects (pointers into the tree) is returned.  The parameters that
can be passed in are (in order, all scalars):

Regexp - Used to match against each part's Content-Type header,
specifically the type and not the rest of the header.  ie: "Content-type:
text/html; encoding=quoted-printable" has a type of "text/html".  If no
regexp is specified, find_parts() will return an empty array.

Only_leaves - By default, find_parts() will return any part that matches
the regexp, including multipart.  If you only want to see leaves of the
tree (ie: parts that aren't multipart), set this to true (1).

Recursive - By default, when find_parts() finds a multipart which has
parts underneath it, it will recurse through all sub-children.  If set to 0,
only look at the part and any direct children of the part.

=cut

# Used to find any MIME parts whose simple content-type matches a given regexp
# Searches it's own and any children parts.  Returns an array of MIME
# objects which match.  Our callers may expect the default behavior which is a
# depth-first array of parts.
#
sub find_parts {
  my ($self, $re, $onlyleaves, $recursive) = @_;

  # Didn't pass an RE?  Just abort.
  return () unless defined $re && $re ne '';

  $onlyleaves = 0 unless defined $onlyleaves;

  my $depth;
  if (defined $recursive && $recursive == 0) {
    $depth = 1;
  }
  
  my @ret;
  my @search = ( $self );

  while (my $part = shift @search) {
    # If this object matches, mark it for return.
    my $amialeaf = $part->is_leaf();

    if ( $part->{'type'} =~ /$re/ && (!$onlyleaves || $amialeaf) ) {
      push(@ret, $part);
    }
  
    if ( !$amialeaf && (!defined $depth || $depth > 0)) {
      $depth-- if defined $depth;
      unshift(@search, @{$part->{'body_parts'}});
    }
  }

  return @ret;
}

=item header()

Stores and retrieves headers from a specific MIME part.  The first
parameter is the header name.  If there is no other parameter, the header
is retrieved.  If there is a second parameter, the header is stored.

Header names are case-insensitive and are stored in both raw and
decoded form.  Using header(), only the decoded form is retrievable.

For retrieval, if header() is called in an array context, an array will
be returned with each header entry in a different element.  In a scalar
context, the last specific header is returned.

ie: If 'Subject' is specified as the header, and there are 2 Subject
headers in a message, the last/bottom one in the message is returned in
scalar context or both are returned in array context.

=cut

# Store or retrieve headers from a given MIME object
#
sub header {
  my $self   = shift;
  my $rawkey = shift;

  return unless defined $rawkey;

  # we're going to do things case insensitively
  my $key    = lc($rawkey);

  # Trim whitespace off of the header keys
  #$key       =~ s/^\s+//;
  #$key       =~ s/\s+$//;

  if (@_) {
    my $raw_value = shift;
    return unless defined $raw_value;

    # Bound the number of stored header fields.  Excess fields are still
    # in the pristine copy.  Fields that decide how the message is parsed
    # and scored (MIME structure, originator, subject...) are still stored
    # after the cap, a few of each.
    my $replace;
    if (@{ $self->{'header_order'} || [] } >= MAX_HEADER_FIELDS) {
      $self->{'truncated_header'} = 1;
      $self->{'too_many_header_fields'} = 1;
      return unless $ESSENTIAL_HEADERS{$key};
      # past the limit for its name a field replaces the last one stored, so
      # that the last field of a name is the same one as without the cap
      $replace =
        @{ $self->{'headers'}->{$key} || [] } >= MAX_ESSENTIAL_HEADER_FIELDS;
    }

    if ($replace) {
      pop @{ $self->{'headers'}->{$key} };
      pop @{ $self->{'raw_headers'}->{$key} };
    } else {
      push @{ $self->{'header_order'} }, $rawkey;
    }
    if ( !exists $self->{'headers'}->{$key} ) {
      $self->{'headers'}->{$key} = [];
      $self->{'raw_headers'}->{$key} = [];
    }

    my $dec_value = $raw_value;
    $dec_value =~ s/\n[ \t]+/ /gs;
    $dec_value =~ s/\s+$//s;
    $dec_value =~ s/^\s+//s;
    push @{ $self->{'headers'}->{$key} }, _decode_header($dec_value,$key);

    push @{ $self->{'raw_headers'}->{$key} }, $raw_value;

    return $self->{'headers'}->{$key}->[-1];
  }

  if (wantarray) {
    return unless exists $self->{'headers'}->{$key};
    return @{ $self->{'headers'}->{$key} };
  }
  else {
    return '' unless exists $self->{'headers'}->{$key};
    return $self->{'headers'}->{$key}->[-1];
  }
}

=item raw_header()

Retrieves the raw version of headers from a specific MIME part.  The only
parameter is the header name.  Header names are case-insensitive.

For retrieval, if raw_header() is called in an array context, an array
will be returned with each header entry in a different element.  In a
scalar context, the last specific header is returned.

ie: If 'Subject' is specified as the header, and there are 2 Subject
headers in a message, the last/bottom one in the message is returned in
scalar context or both are returned in array context.

=cut

# Retrieve raw headers from a given MIME object
#
sub raw_header {
  my $self = shift;
  my $key  = lc(shift);

  # Trim whitespace off of the header keys
  $key       =~ s/^\s+//;
  $key       =~ s/\s+$//;

  if (wantarray) {
    return unless exists $self->{'raw_headers'}->{$key};
    return @{ $self->{'raw_headers'}->{$key} };
  }
  else {
    return '' unless exists $self->{'raw_headers'}->{$key};
    return $self->{'raw_headers'}->{$key}->[-1];
  }
}

=item add_body_part()

Adds a Node child object to the current node object.

=cut

# Add a MIME child part to ourselves
sub add_body_part {
  my($self, $part) = @_;

  dbg("message: added part, type: ".$part->{'type'});
  push @{ $self->{'body_parts'} }, $part;
}

=item is_leaf()

Returns true if the tree node in question is a leaf of the tree (ie:
has no children of its own).  Note: This function may return odd results
unless the message has been mime parsed via _do_parse()!

=cut

sub is_leaf {
  my($self) = @_;
  return !exists $self->{'body_parts'};
}

=item raw()

Return a reference to the raw array.  Treat this as READ ONLY.

=cut

sub raw {
  my $self = shift;

  # Ok, if we're called we are expected to return an array.
  # so if it's a file reference, read in the message into an array...
  #
  # NOTE: that "ref undef" works, so don't bother checking for a defined var
  # first.
  if (ref $self->{'raw'} eq 'GLOB') {
    my $fd = $self->{'raw'};
    seek($fd, 0, 0)  or die "message: cannot rewind file: $!";

    # dbg("message: (raw) reading mime part from a temporary file");
    my($nread,$raw_str); $raw_str = '';
    while ( $nread=sysread($fd, $raw_str, 16384, length $raw_str) ) { }
    defined $nread  or die "error reading: $!";
    my @array = split(/^/m, $raw_str, -1);

    dbg("message: empty message read")  if $raw_str eq '';
    return \@array;
  }

  return $self->{'raw'};
}

=item decode()

If necessary, decode the part text as base64 or quoted-printable.
The decoded text will be returned as a scalar string.  An optional length
parameter can be passed in which limits how much decoded data is returned.
If the scalar isn't needed, call with "0" as a parameter.

=cut

sub decode {
  my($self, $bytes) = @_;

  if ( !exists $self->{'decoded'} ) {
    # Someone is looking for a decoded part where there is no raw data
    # (multipart or subparsed message, etc.)  Just return undef.
    return  if !exists $self->{'raw'};

    my $raw;

    # if the part is held in a temp file, read it into the scalar
    if (ref $self->{'raw'} eq 'GLOB') {
      my $fd = $self->{'raw'};
      seek($fd, 0, 0)  or die "message: cannot rewind file: $!";

      # dbg("message: (decode) reading mime part from a temporary file");
      my($nread,$raw_str); $raw = '';
      while ( $nread=sysread($fd, $raw, 16384, length $raw) ) { }
      defined $nread  or die "error reading: $!";

      dbg("message: empty message read from a temp file")  if $raw eq '';
    }
    else {
      # create a new scalar from the raw array in memory
      $raw = join('', @{$self->{'raw'}});
    }

    my $encoding = lc $self->header('content-transfer-encoding') || '';

    if ( $encoding eq 'quoted-printable' ) {
      dbg("message: decoding quoted-printable");
      $self->{'decoded'} = Mail::SpamAssassin::Util::qp_decode($raw);
      $self->{'decoded'} =~ s/\015\012/\012/gs;
    }
    elsif ( $encoding eq 'base64' ) {
      dbg("message: decoding base64");

      # if it's not defined or is 0, do the whole thing, otherwise only decode
      # a portion
      if ($bytes) {
        return Mail::SpamAssassin::Util::base64_decode($raw, $bytes);
      }
      else {
        # Generate the decoded output
        $self->{'decoded'} = Mail::SpamAssassin::Util::base64_decode($raw);
      }

      if ( $self->{'type'} =~ m@^(?:text|message)\b/@i ) {
        $self->{'decoded'} =~ s/\015\012/\012/gs;
      }
    }
    else {
      # Encoding is one of 7bit, 8bit, binary or x-something
      if ( $encoding ) {
        dbg("message: decoding other encoding type ($encoding), ignoring");
      }
      else {
        dbg("message: no encoding detected");
      }
      $self->{'decoded'} = $raw;
    }
  }

  if ( !defined $bytes || $bytes ) {
    if ( !defined $bytes ) {
      # force a copy
      return '' . $self->{'decoded'};
    }
    else {
      return substr($self->{'decoded'}, 0, $bytes);
    }
  }
}

=item decode_and_normalize()

Decode this part (as C<decode()> does) and, where the declared character set
allows it, transcode the result from bytes to perl characters.

Returns two scalars: the text, and a flag that is true when the text is in
perl characters (utf8 flag on) and false when it is still bytes.  Callers that
do not care about the distinction can ignore the second value; those feeding
the text to a parser that must be told which it is getting (e.g.
L<Mail::SpamAssassin::HTML>) need it.

Whether transcoding happens at all depends on the C<normalize_charset>
setting and on the declared charset: with normalization off, only text that
is declared US-ASCII or UTF-8 and really does decode as UTF-8 is converted.

=cut

sub decode_and_normalize {
  my ($self) = @_;

  my $text = $self->decode;
  return (undef, 0) if !defined $text;

  my $charset = $self->{charset};
  if (!defined $charset) {
    dbg("message: no charset declared, using us-ascii");
    $charset = 'us-ascii';
  }

  # Is the returned text in perl characters, or still bytes?
  my $character_semantics = 0;  # $text is in bytes
  if ($self->{normalize} && $enc_utf8) {  # charset decoding requested
    # Return Unicode characters rather than octets.  For HTML this also avoids
    # a HTML::Parser bug in utf8_mode
    #   https://rt.cpan.org/Public/Bug/Display.html?id=99755
    #   Note: the above bug was fixed in HTML-Parser 3.72, January 2016.
    # Avoid unnecessary step of encoding-then-decoding by telling
    # subroutine _normalize() to return Unicode text.  See Bug 7133
    #
    # Pass an undeclared charset through as undef, not us-ascii, so
    # _normalize() can detect it (e.g. undeclared UTF-16).  Not for a
    # text/plain or text/html part of the message without a byte order
    # mark: a reader does not show that as UTF-16, so it is read as us-ascii.
    # The same for one with a mark that is not valid UTF-16 to its end.
    my $declared = $self->{charset};
    if ((!defined $declared || $declared eq '') && !$self->{synthetic}
        && $self->effective_type =~ m{^text/(?:plain|html)\z}
        && ($text !~ /^(?:\xff\xfe|\xfe\xff)/
            || !eval { Encode::decode('UTF-16', $text,
                         Encode::FB_CROAK | Encode::LEAVE_SRC); 1 })) {
      $declared = 'us-ascii';
    }
    $character_semantics = 1;  # $text will be in characters
    $text = _normalize($text, $declared, 1); # bytes to chars
  } elsif ($charset =~ /^(?:US-ASCII|UTF-8)\z/i) {
    if ($text !~ tr/\x00-\x7F//c) {
      # all-ASCII, keep as octets (utf8 flag off)
      dbg("message: contains only US-ASCII characters, declared %s, not decoding",
        $charset);
    } else { # non-ASCII, try UTF-8
      my $rv;
      # with some luck input can be interpreted as UTF-8
      if (eval { $rv = $enc_utf8->decode($text, Encode::FB_CROAK | Encode::LEAVE_SRC); defined $rv }) {
        $text = $rv;  # decoded to perl characters
        $character_semantics = 1;  # $text will be in characters
        dbg("message: decoded as charset UTF-8, declared %s", $charset);
      } else {
        my $err = '';
        if ($@) {
          $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
          $err = " ($err)";
        }
        dbg("message: failed decoding as charset UTF-8, declared %s%s",
          $charset, $err);
      }
    }
  } else {
    dbg("message: 'normalize_charset' is off, encoding will likely ".
        "be misinterpreted; declared charset: %s", $charset);
  }

  return ($text, $character_semantics);
}

# Detect UTF-16 and its byte order.  Returns an Encode decoder -- UTF-16 when
# there is a BOM (it consumes the BOM and takes the byte order from it), or
# UTF-16LE / UTF-16BE when the spaces or the NUL bytes show the byte order --
# or undef when the data does not look like UTF-16.  With a true second
# argument (the charset is declared UTF-16), the byte order with more spaces
# (U+0020) in the whole text is tried first.  The NUL test examines only the
# first 1024 bytes.
sub detect_utf16 {
	if( $_[0] =~ /^(?:\xff\xfe|\xfe\xff)/ ) {
		dbg( "message: detect_utf16: found BOM" );
		return Encode::find_encoding("UTF-16");
	}

	# Text declared UTF-16: the byte order with more spaces in the whole
	# text
	if( $_[1] ) {
		my( $le, $be ) = ( 0, 0 );
		$le++ while $_[0] =~ /\G(?:..)*?\x20\x00/gs;
		$be++ while $_[0] =~ /\G(?:..)*?\x00\x20/gs;
		if( $le != $be ) {
			dbg( "message: detect_utf16: UTF-16%s by its spaces", $le > $be ? 'LE' : 'BE' );
			return Encode::find_encoding( $le > $be ? "UTF-16LE" : "UTF-16BE" );
		}
	}

	# In UTF-16 text that is mostly ASCII, the high byte of each code unit is
	# NUL: the odd bytes in UTF-16LE, the even bytes in UTF-16BE.  Require NULs
	# in at least a quarter of the code units at one offset and few at the
	# other, so a stray NUL in 8-bit text (or binary noise) is not mistaken for
	# UTF-16.  UTF-16 with little ASCII (e.g. CJK) and no BOM is not detected.
	my $data = substr($_[0], 0, 1024);
	my $units = int(length($data) / 2);
	my ($nul_even, $nul_odd) = (0, 0);
	for my $i (0 .. $units - 1) {
		$nul_even++ if substr($data, 2*$i, 1) eq "\x00";
		$nul_odd++  if substr($data, 2*$i+1, 1) eq "\x00";
	}

	if( $units && $nul_odd*4 >= $units && $nul_even*4 <= $nul_odd ) {
		dbg( "message: detect_utf16: UTF-16LE" );
		return Encode::find_encoding("UTF-16LE");
	}
	if( $units && $nul_even*4 >= $units && $nul_odd*4 <= $nul_even ) {
		dbg( "message: detect_utf16: UTF-16BE" );
		return Encode::find_encoding("UTF-16BE");
	}
	dbg( "message: detect_utf16: not UTF-16" );
	return;
}

# Look at a text scalar and determine whether it should be rendered
# as text/html.
#
# This is not a public function.
# 
sub _html_render {
  if ($_[0] =~ m/^(.{0,18}?<(?:body|head|html|img|pre|table|title)(?:\s.{0,18}?)?>)/is)
  {
    my $pad = $1;
    my $count = 0;
    $count += ($pad =~ tr/\n//d) * 2;
    $count += ($pad =~ tr/\n//cd);
    return ($count < 24);
  }
  return 0;
}

# Decode character set of a given text to perl characters (Unicode),
# then encode into UTF-8 octets if requested.
#
sub _normalize {
# my $data = $_[0];  # avoid copying large strings
  my $charset_declared = $_[1];
  my $return_decoded = $_[2];  # true: Unicode characters, false: UTF-8 octets
  my $insist_on_declared_charset = $_[3];  # no FB_CROAK in Encode::decode

  # The caller may have no declared charset (e.g. a handler-produced pseudo-part).
  # Treat that as "unknown" -- an empty string that matches none of the charset-name
  # patterns below -- rather than letting undef leak into every `=~` (which warns).
  $charset_declared = '' unless defined $charset_declared;

  warn "message: _normalize() was given characters, expected bytes: $_[0]\n"
    if utf8::is_utf8($_[0]);

  # workaround for Encode::decode taint laundering bug [rt.cpan.org #84879]
  my $data_taint = substr($_[0], 0, 0);  # empty string, tainted like $data

  # number of characters with code above 127
  my $cnt_8bits = $_[0] =~ tr/\x00-\x7F//c;

  if (!$cnt_8bits &&
      $charset_declared =~
        /^(?: (?:US-)?ASCII | ANSI[_ ]? X3\.4- (?:1986|1968) |
              ISO646-US )\z/xsi)
  { # declared as US-ASCII (a.k.a. ANSI X3.4-1986) and it really is
    dbg("message: contains only US-ASCII characters, declared %s, not decoding",
      $charset_declared);
    return $_[0];  # is all-ASCII, no need for decoding
  }

  if (!$cnt_8bits &&
      $charset_declared =~
        /^(?: ISO[ -]?8859 (?: - \d{1,2} )? | Windows-\d{4} |
              UTF-?8 | (KOI8|EUC)-[A-Z]{1,2} |
              Big5 | GBK | GB[ -]?18030 (?:-20\d\d)? )\z/xsi)
  { # declared as extended ASCII, but it is actually a plain 7-bit US-ASCII
    dbg("message: contains only US-ASCII characters, declared %s, not decoding",
      $charset_declared);
    return $_[0];  # is all-ASCII, no need for decoding
  }

  # Try first to strictly decode based on a declared character set.

  my $rv;

  # Try first as UTF-8 ignoring declaring?
  my $tried_utf8;
  if ($cnt_8bits && !$insist_on_declared_charset) {
    if (eval { $rv = $enc_utf8->decode($_[0], Encode::FB_CROAK | Encode::LEAVE_SRC); defined $rv }) {
      dbg("message: decoded as charset UTF-8, declared %s",
        $charset_declared);
      return $_[0]  if !$return_decoded;
      $rv .= $data_taint;  # carry taintedness over, avoid Encode bug
      return $rv;  # decoded
    } else {
      my $err = '';
      if ($@) {
        $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
        $err = " ($err)";
      }
      dbg("message: failed decoding as charset UTF-8, declared %s%s",
        $charset_declared, $err);
      $tried_utf8 = 1;
    }
  }

  if ($charset_declared eq '' || $charset_declared =~ /^UTF[ -]?16/i) {
    # Undeclared, or declared UTF-16: raw UTF-16 is full of NUL bytes that no
    # text rule can match.  A BOM, the byte order of the spaces (declared
    # UTF-16 only) or the NUL pattern found by detect_utf16() wins over the
    # label
    # Failing that, a UTF-16 label is trusted: its byte order if it names one,
    # else big-endian (RFC 2781).  Undeclared text that is not UTF-16 is left
    # to the detection fallbacks below.
    #
    # With a BOM, the spaces or the NUL pattern the data is known to be
    # UTF-16, so decode leniently: a lone surrogate (legal in a JavaScript
    # string, e.g. a pair split across two string literals) becomes U+FFFD
    # instead of failing the whole part.  A label alone is weaker evidence, so
    # that decode stays strict.
    #
    # The lenient check must be exactly FB_DEFAULT (0), without LEAVE_SRC:
    # Encode::Unicode before Encode 2.99 (e.g. core Encode of perl <= 5.28)
    # croaks on a malformed surrogate whenever check is non-zero, LEAVE_SRC
    # included.  With check 0 Encode never modifies the source anyway.
    my $decoder = detect_utf16( $_[0], $charset_declared ne '' );
    my $check = Encode::FB_DEFAULT;
    if (!defined $decoder && $charset_declared ne '') {
      $decoder = Encode::find_encoding(
                   $charset_declared =~ /LE\z/i ? 'UTF-16LE' : 'UTF-16BE');
      $check = Encode::FB_CROAK | Encode::LEAVE_SRC;
    }
    if (defined $decoder) {
      if (eval { $rv = $decoder->decode($_[0], $check); defined $rv }) {
        dbg("message: decoded as charset %s, declared %s",
          $decoder->name, $charset_declared);
        utf8::encode($rv) if !$return_decoded;
        $rv .= $data_taint;  # carry taintedness over, avoid Encode bug
        return $rv;  # decoded
      } else {
        my $err = '';
        if ($@) {
          $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
          $err = " ($err)";
        }
        dbg("message: failed decoding as charset %s, declared %s%s",
          $decoder->name, $charset_declared, $err);
      }
    };
  } elsif ($charset_declared =~ /^(?:US-)?ASCII\z/i
           && !$insist_on_declared_charset) {
    # declared as US-ASCII but contains 8-bit characters, makes no sense
    # to attempt decoding first as strict US-ASCII as we know it would fail

  } else {
    # try decoding as a declared character set

    # ->  http://en.wikipedia.org/wiki/Windows-1252
    # Windows-1252 character encoding is a superset of ISO 8859-1, but differs
    # from the IANA's ISO-8859-1 by using displayable characters rather than
    # control characters in the 80 to 9F (hex) range. [...]
    # It is very common to mislabel Windows-1252 text with the charset label
    # ISO-8859-1. A common result was that all the quotes and apostrophes
    # (produced by "smart quotes" in word-processing software) were replaced
    # with question marks or boxes on non-Windows operating systems, making
    # text difficult to read. Most modern web browsers and e-mail clients
    # treat the MIME charset ISO-8859-1 as Windows-1252 to accommodate
    # such mislabeling. This is now standard behavior in the draft HTML 5
    # specification, which requires that documents advertised as ISO-8859-1
    # actually be parsed with the Windows-1252 encoding.
    #
    my($chset, $decoder);
    if ($charset_declared =~ /^(?: ISO-?8859-1 | Windows-1252 | CP1252 )\z/xi) {
      $chset = 'Windows-1252'; $decoder = $enc_w1252;
    } elsif ($charset_declared =~ /^UTF-?8\z/i) {
      $chset = 'UTF-8'; $decoder = $enc_utf8;
    } else {
      $chset = $charset_declared;
      $decoder = Mail::SpamAssassin::Util::find_charset_encoding($chset);
      if (!$decoder && $chset =~ /^GB[ -]?18030(?:-20\d\d)?\z/i) {
        $decoder = Encode::find_encoding('GBK');  # a subset of GB18030
        dbg("message: no decoder for a declared charset %s, using GBK",
            $chset)  if $decoder;
      }
    }
    if (!$decoder) {
      dbg("message: failed decoding, no decoder for a declared charset %s",
          $chset);
    }
    else {
      my $check_flags = Encode::LEAVE_SRC;
      $check_flags |= Encode::FB_CROAK  unless $insist_on_declared_charset || ($tried_utf8 && $chset eq 'UTF-8');
      my $err = '';
      if (eval { $rv = $decoder->decode($_[0], $check_flags); defined $rv }) {
        dbg("message: decoded as charset %s, declared %s",
          $decoder->name, $charset_declared);
      } else {
        if ($@) {
          $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
          $err = " ($err)";
        }
        dbg("message: failed decoding as charset %s, declared %s%s",
          $decoder->name, $charset_declared, $err);
      }
    }
  }

  # If the above failed, check if it is US-ASCII, possibly extended by few
  # NBSP or SHY characters from ISO-8859-* or Windows-1252, or containing
  # some popular punctuation or special characters from Windows-1252 in
  # the \x80-\x9F range (which is unassigned in ISO-8859-*).
  # Note that Windows-1252 is a proper superset of ISO-8859-1.
  #
  if (!defined $rv && !$cnt_8bits) {
    dbg("message: contains only US-ASCII characters, declared %s, not decoding",
        $charset_declared);
    return $_[0];  # is all-ASCII, no need for decoding

  } elsif (!defined $rv && $enc_w1252 &&
     #             ASCII  NBSP (c) SHY  '   "  ...   '".-   TM
     #$_[0] !~ tr/\x00-\x7F\xA0\xA9\xAD\x82\x84\x85\x91-\x97\x99//c)
     # Bug 7656: Include latin1 diacritic letters to Windows-1252 autodetection,
     # Encode::Detect::Detector might identify them as Windows-1255 (Hebrew!)
      $_[0] !~ tr/\x00-\x7f\xa0\xa9\xad\x82\x84\x85\x91-\x97\x99\xc0-\xd6\xd8-\xde\xe0-\xf6\xf8-\xfe//c)
  { # ASCII + NBSP + SHY + some punctuation characters
    # NBSP (A0) and SHY (AD) are at the same position in ISO-8859-* too
    # consider also: AE (r), 80 Euro
    my $err = '';
    eval { $rv = $enc_w1252->decode($_[0], Encode::FB_CROAK | Encode::LEAVE_SRC) };
    if ($@) {
      $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
      $err = " ($err)";
    }
    # the above can't fail, but keep code general just in case
    dbg("message: %s as guessed charset %s, declared %s%s",
        defined $rv ? 'decoded' : 'failed decoding',
        'Windows-1252', $charset_declared, $err);
  }

  # If we were unsuccessful so far, try some guesswork
  # based on Encode::Detect::Detector .

  if (defined $rv) {
    # done, no need for guesswork
  } elsif (!$have_encode_detector) {
    dbg("message: Encode::Detect::Detector not available, declared %s failed",
        $charset_declared);
  } else {
    my $charset_detected = Encode::Detect::Detector::detect($_[0]);
    if ($charset_detected && lc $charset_detected ne lc $charset_declared) {
      my $decoder = Encode::find_encoding($charset_detected);
      if (!$decoder && $charset_detected =~ /^GB[ -]?18030(?:-20\d\d)?\z/i) {
        $decoder = Encode::find_encoding('GBK');  # a subset of GB18030
        dbg("message: no decoder for a detected charset %s, using GBK",
            $charset_detected)  if $decoder;
      }
      if (!$decoder) {
        dbg("message: failed decoding, no decoder for a detected charset %s",
            $charset_detected);
      } else {
        my $err = '';
        eval { $rv = $decoder->decode($_[0], Encode::FB_CROAK | Encode::LEAVE_SRC) };
        if ($@) {
          $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
          $err = " ($err)";
        }
        dbg("message: %s as detected charset %s, declared %s%s",
            defined $rv ? 'decoded' : 'failed decoding',
            $charset_detected, $charset_declared, $err);
      }
    }
  }

  if (!defined $rv) {  # all decoding attempts failed so far, probably garbage
    # go for Windows-1252 which can't fail
    my $err = '';
    eval { $rv = $enc_w1252->decode($_[0]) };
    if ($@) {
      $err = $@; $err =~ s/\s+/ /gs; $err =~ s/(.*) at .*/$1/;
      $err = " ($err)";
    }
    dbg("message: %s as last-resort charset %s, declared %s%s",
        defined $rv ? 'decoded' : 'failed decoding',
        'Windows-1252', $charset_declared, $err);
  }

  if (!defined $rv) {  # just in case - all decoding attempts failed so far
    return $_[0];  # garbage-in / garbage-out, return unchanged octets
  }
  # decoding octets to characters was successful
  if (!$return_decoded) {
    # utf8::encode() is much faster than $enc_utf8->encode on utf8-flagged arg
    utf8::encode($rv);  # encode Unicode characters to UTF-8 octets
  }
  $rv .= $data_taint;  # carry taintedness over, avoid Encode bug
  return $rv;
}

# The canonical type for a MIME type, after the aliases in %mime_type_map
sub canonical_type {
  my ($type) = @_;
  return $mime_type_map{$type} // $type;
}

# Parse effective content type (Bug 6260, 6439)
sub effective_type {
  my ($self) = @_;
  if (!exists $self->{'effective_type'}) {
    my $name = $self->{'name'} // '';
    my $ext;
    $ext = lc $1 if $name =~ /\.([^.]+)$/;
    # Text parts are always displayed inline unless declared as an attachment.
    # Inline parts should use the declared type. Attachments should use the file extension.
    if ( defined $ext && exists $file_type_map{$ext} &&
         ( ($self->{'disposition'} // '') eq 'attachment' ||
           canonical_type($self->{'type'} // '') !~ m{^text/(?:plain|html)\z} ) ) {
      $self->{'effective_type'} = $file_type_map{$ext};
    } else {
      $self->{'effective_type'} = canonical_type($self->{'type'});
    }

    # Let the part's magic bytes overrule a label that isn't text, or an
    # extension we don't know.  A text part is rendered as text by whatever
    # opens it, whatever it starts with, so "GIF89a" ahead of a phishing page
    # must not take it from the HTML handler; this also keeps message/* (the
    # subparse decision) out of reach.  Anything else is opened by something
    # that reads the bytes itself: WinRAR opens a RAR named ".bz2".  1024 bytes
    # covers tar's "ustar" at 257 and a PDF header behind leading junk.
    if (exists $self->{'raw'} &&
        (defined $ext && !exists $file_type_map{$ext} ||
         ($self->{'effective_type'} // '') !~ m{^(?:text|message)/|^image/svg\+xml$}))
    {
      my $head = $self->decode(1024);
      my $magic = Mail::SpamAssassin::Util::content_type_from_magic(\$head);
      if (defined $magic && $magic ne ($self->{'effective_type'} // '') &&
          !$magic_compatible{$magic}{$self->{'effective_type'} // ''}) {
        dbg("message: part content is %s, labelled %s (name '%s')",
            $magic, $self->{'effective_type'} // '', $name);
        $self->{'effective_type'} = $magic;
      }
    }
  }
  return $self->{'effective_type'};
}

=item rendered()

Returns the rendered text for this part, as two scalars: the rendered type
and the rendered text.

text/plain parts are rendered here (charset-decoded, see
C<decode_and_normalize()>).  Every other type is rendered by its registered
MIME-part handler, which publishes the result with C<set_rendered()> during
C<apply_handlers()>; this method then just returns what the handler cached.
text/html, for instance, is rendered by
L<Mail::SpamAssassin::Handler::HTML>.

Returns C<(undef,undef)> for a part that is neither text/plain nor rendered by
a handler -- including a text/html part reached before the handlers have run,
or when no handler is registered for its type.

=cut

sub rendered {
  my ($self) = @_;

  # Cached?  Either rendered below on an earlier call, or published by the
  # part's MIME handler via set_rendered().
  if (exists $self->{rendered}) {
    return ($self->{rendered_type}, $self->{rendered});
  }

  # We only render text/plain here; everything else is a handler's job.
  # Note: for bug 4843, make sure to skip text/calendar parts
  # we also want to skip things like text/x-vcard
  # text/x-aol is ignored here, but looks like text/html ...
  my $type = $self->effective_type();
  return (undef,undef)  if $type ne 'text/plain';

  my ($text) = $self->decode_and_normalize();
  return (undef,undef)  if !defined $text;

  $self->{rendered_type} = $type;
  $self->{rendered} = $self->{visible_rendered} = $text;
  $self->{invisible_rendered} = '';

  return ($self->{rendered_type}, $self->{rendered});
}

=item set_rendered($text, $type, $invisible, $visible)

Set the rendered text and type for the given part.  If type is not
specified, and text is a defined value, a default of 'text/plain' is used.
This is how a MIME-part handler publishes the text it extracted, so that
ordinary body rules can match it.

C<$invisible> and C<$visible> are optional.  A caller whose renderer
distinguishes text the recipient can see from text it cannot (currently
L<Mail::SpamAssassin::Handler::HTML>) passes both, where C<$text> is
everything and C<$visible> is the visible subset.  Omit them and all of
C<$text> counts as visible, with no invisible text -- the right answer for a
renderer with no notion of hidden content, such as OCR or document text
extraction.

=cut

sub set_rendered {
  my ($self, $text, $type, $invisible, $visible) = @_;

  $type = 'text/plain' if (!defined $type && defined $text);

  $self->{'rendered_type'} = $type;
  $self->{'rendered'} = $text;
  # Only a renderer that can tell hidden text from shown text passes these;
  # for everyone else all of the rendered text is visible.
  $self->{'visible_rendered'} = defined $visible ? $visible : $text;
  $self->{'invisible_rendered'} =
    defined $invisible ? $invisible : (defined $text ? '' : undef);
}

=item visible_rendered()

Render and return the visible text in this part.

=cut

sub visible_rendered {
  my ($self) = @_;
  $self->rendered();  # ignore return, we want just this:
  return ($self->{rendered_type}, $self->{visible_rendered});
}

=item invisible_rendered()

Render and return the invisible text in this part.

=cut

sub invisible_rendered {
  my ($self) = @_;
  $self->rendered();  # ignore return, we want just this:
  return ($self->{rendered_type}, $self->{invisible_rendered});
}

=item content_summary()

Returns an array of scalars describing the mime parts of the message.
Note: This function requires that the message be parsed first!

=cut

# return an array with scalars describing mime parts
sub content_summary {
  my($self) = @_;

  my @ret = ( [ $self->{'type'} ] );
  my @search;

  if (exists $self->{'body_parts'}) {
    my $count = @{$self->{'body_parts'}};
    for(my $i=0; $i<$count; $i++) {
      push(@search, [ $i+1, $self->{'body_parts'}->[$i] ]);
    }
  }

  while(my $part = shift @search) {
    my($index, $part) = @{$part};
    push(@{$ret[$index]}, $part->{'type'});
    if (exists $part->{'body_parts'}) {
      unshift(@search, map { [ $index, $_ ] } @{$part->{'body_parts'}});
    }
  }

  return map { join(",", @{$_}) } @ret;
}

=item delete_header()

Delete the specified header (decoded and raw) from the Node information.

=cut

sub delete_header {
  my($self, $hdr) = @_;

  foreach ( grep(/^${hdr}$/i, keys %{$self->{'headers'}}) ) {
    delete $self->{'headers'}->{$_};
    delete $self->{'raw_headers'}->{$_};
  }
  
  my @neworder = grep(!/^${hdr}$/i, @{$self->{'header_order'}});
  $self->{'header_order'} = \@neworder;
}

# decode 'encoded-word' (RFC 2047, RFC 2231)
sub _decode_mime_encoded_word {
  my ( $encoding, $cte, $data ) = @_;

  if ( uc $cte eq 'B' ) {
    # base 64 encoded
    $data = Mail::SpamAssassin::Util::base64_decode($data);
  }
  elsif ( uc $cte eq 'Q' ) {
    # quoted printable

    # the RFC states that in the encoded text, "_" is equal to "=20"
    $data =~ s/_/=20/g;

    $data = Mail::SpamAssassin::Util::qp_decode($data);
  }
  else {
    # not possible since the input has already been limited to 'B' and 'Q'
    die "message: unknown encoding type '$cte' in RFC 2047 header";
  }

  if (defined $encoding) {
    # RFC 2231 section 5: Language specification in Encoded Words
    #   =?US-ASCII*EN?Q?Keith_Moore?=
    # strip optional language information following an asterisk
    $encoding =~ s{ \* .* \z }{}xs;

    $data = _normalize($data, $encoding, 0, 1);  # transcode to UTF-8 octets
  }
  # dbg("message: _decode_mime_encoded_word (%s, %s): %s",
  #     $cte, $encoding || '-', $data);

  return $data;  # as UTF-8 octets
}

# Decode base64 and quoted-printable in headers according to RFC 2047.
#
sub _decode_header {
  my($header_field_body, $header_field_name) = @_;

  return '' unless defined $header_field_body && $header_field_body ne '';

  # deal with folding and cream the newlines and such
  $header_field_body =~ s/\n[ \t]/\n /g;  # turning tab into space on folds
  $header_field_body =~ s/\015?\012//gs;

  if ($header_field_body =~ tr/\x00-\x7F//c) {
    # Non-ASCII characters in header are not allowed by RFC 5322, but
    # RFC 6532 relaxed the rule and allows UTF-8 encoding in header
    # field bodies; no other encoding is allowed there (apart from
    # RFC 2047 MIME encoded words, which must be all-ASCII anyway).
    # The following call keeps UTF-8 octets if valid, otherwise tries
    # some decoding guesswork so that the result is valid UTF-8 (octets).
    $header_field_body = _normalize($header_field_body, 'UTF-8', 0);
  }

  if ($header_field_name =~
       /^ (?: Received | (?:Resent-)? (?: Message-ID | Date ) |
              MIME-Version | References | In-Reply-To | List-.* ) \z /xsi ) {
    # Bug 6945: some header fields must not be processed for MIME encoding
    # Bug 7249: leave out the Content-*

  } elsif (index($header_field_body, '=?') != -1) {  # triage for possible encoded-words
    local($1,$2,$3,$4);

    # Multiple encoded sections must ignore the interim whitespace.
    # To avoid possible FPs with (\s+(?==\?))?, look for the whole RE
    # separated by whitespace.
    $header_field_body =~
      s{ (   = \? [A-Za-z0-9*_-]+ \? [bqBQ] \? [^?]* \? = ) \s+
         (?= = \? [A-Za-z0-9*_-]+ \? [bqBQ] \? [^?]* \? = ) }{$1}xsg;

    # Bug 7249: work around violations of the RFC 2047 section 5 requirement:
    #   Each 'encoded-word' MUST represent an integral number of characters.
    #   A multi-octet character may not be split across adjacent 'encoded-word's
    # Unfortunately such violations are not uncommon.
    #
    # Bug 7307: to deal with the above, base64/QP decoding must be decoupled
    # from decoding a specified multi-byte character set into UTF-8.
    # A previous simpler code could not handle base64 fill bits correctly
    # (merging of adjacent encoded sections before base64/QP decoding them).

    my @sections;  # array of pairs: [string, encoding]
    my $last_encoding = '';
    while ( $header_field_body =~
              m{ \G = \? ([A-Za-z0-9*_-]+) \? ([bqBQ]) \? ([^?]*) \? =
                  | ( [^=]+ | . ) }xsg ) {
      my($encoding, $str);
      if (defined $1) {  # we have an encoded section
        $encoding = lc $1;
        # decode base64 / QP decoding, remember encoding charset
        $str = _decode_mime_encoded_word(undef, $2, $3);
      } else {  # non-encoded text
        $encoding = '';
        $str = $4;
      }
      if ($encoding eq $last_encoding && @sections) {
        # merge sections with same encoding - in violation of RFC 2047 sect.5
        $sections[$#sections]->[0] .= $str;
      } else {
        push(@sections, [$str, $encoding]);
      }
      $last_encoding = $encoding;
    }

    # transcode encoded RFC 2047 substrings (already base64/QP-decoded)
    # into UTF-8 octets, leave everything else unchanged as it is supposed
    # to be UTF-8 (RFC 6532) or its plain US-ASCII subset (RFC 5322);
    #
    my $decoded_result = '';
    for my $sect (@sections) {
      my $encoding = $sect->[1];
      # RFC 2231 section 5: Language specification in Encoded Words
      #   =?US-ASCII*EN?Q?Keith_Moore?=
      # strip optional language information following an asterisk
      $encoding =~ s{ \* .* \z }{}xs;
      $decoded_result .=
        $encoding eq '' ? $sect->[0] : _normalize($sect->[0], $encoding, 0, 1);
    }
    # a CR or LF decoded from an encoded word becomes a space
    $decoded_result =~ s/[\015\012]+/ /g;
    $header_field_body = $decoded_result;
  }

  dbg("message: _decode_header %s: %s", $header_field_name, $header_field_body);
  return $header_field_body;
}

=item get_header()

Retrieve a specific header.  Will have a newline at the end and will be
unfolded.  The first parameter is the header name (case-insensitive),
and the second parameter (optional) is whether or not to return the
raw header.

If get_header() is called in an array context, an array will be returned
with each header entry in a different element.  In a scalar context,
the last specific header is returned.

ie: If 'Subject' is specified as the header, and there are 2 Subject
headers in a message, the last/bottom one in the message is returned in
scalar context or both are returned in array context.

Btw, returning the last header field (not the first) happens to be consistent
with DKIM signatures, which search for and cover multiple header fields
bottom-up according to the 'h' tag. Let's keep it this way.

=cut

sub get_header {
  my ($self, $hdr, $raw) = @_;
  $raw ||= 0;

  # And now pick up all the entries into a list
  # This is assumed to include a newline at the end ...
  # This is also assumed to have removed continuation bits ...

  # Deal with the possibility that header() or raw_header() returns undef
  my @hdrs;
  if ( $raw ) {
    if (@hdrs = $self->raw_header($hdr)) {
      s/\015?\012\s+/ /gs  for @hdrs;
    }
  }
  else {
    if (@hdrs = $self->header($hdr)) {
      $_ .= "\n"  for @hdrs;
    }
  }

  if (wantarray) {
    return @hdrs;
  }
  else {
    return @hdrs ? $hdrs[-1] : undef;
  }
}

=item get_all_headers()

Retrieve all headers.  Each header will have a newline at the end and
will be unfolded.  The first parameter (optional) is whether or not to
return the raw headers, and the second parameter (optional) is whether
or not to include the mbox separator.

If get_all_header() is called in an array context, an array will be
returned with each header entry in a different element.  In a scalar
context, the headers are returned in a single scalar.

=back

=cut

# build it and it will not bomb
sub get_all_headers {
  my ($self, $raw, $include_mbox) = @_;
  $raw ||= 0;
  $include_mbox ||= 0;

  my @lines;

  # Walk the fields in message order (linear).  The previous version sorted
  # every distinct header name with a Perl comparator on each call, which is
  # O(n log n) per call and dominated CPU for messages with many headers.
  my(%values, %next);
  my $size = 0;
  for my $rawname (@{$self->{header_order}}) {
    my $name = lc $rawname;
    my $vals = $values{$name} ||= [ $self->get_header($name, $raw) ];
    my $contents = $vals->[ $next{$name}++ ];
    next unless defined $contents;
    $size += length($name) + length($contents) + 2;
    if ($size > MAX_HEADER_LENGTH) {
      $self->{'truncated_header'} = 1;
      last;
    }
    push @lines, $rawname.": ".$contents;
  }

  splice @lines, 0, 0, $self->{mbox_sep} if ( $include_mbox && exists $self->{mbox_sep} );

  return wantarray ? @lines : join ('', @lines);
}

# legacy public API; now a no-op.
sub finish { }

# ---------------------------------------------------------------------------

1;
__END__
