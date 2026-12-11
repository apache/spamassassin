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

Mail::SpamAssassin::Handler::Image - A MIME-part handler for image/* parts

=head1 SYNOPSIS

  loadhandler Mail::SpamAssassin::Handler::Image

  imagetext  RULE_NAME  /pattern/modifiers

  body  IMAGE_TEXT_HEAVY  eval:check_image_text_ratio('0.75')
  describe IMAGE_TEXT_HEAVY  Most of the body text came from images

  body  PHONE_IMAGE_PORTRAIT  eval:check_image_aspect_ratio('0.43', '0.59', '500000')
  describe PHONE_IMAGE_PORTRAIT  Image has portrait phone-display proportions

  body  SQUARE_IMAGE  eval:check_image_aspect_ratio('0.95', '1.05', '10000')
  describe SQUARE_IMAGE  Image is roughly square

  body  IMAGE_BIG  eval:check_image_pixel_count('1000000')
  describe IMAGE_BIG  Message carries at least a megapixel of images

  body  IMAGE_WORDY  eval:check_image_word_count('20')
  describe IMAGE_WORDY  At least 20 words were OCR'd out of images

  body  MANY_IMAGES  eval:check_image_count('5')
  describe MANY_IMAGES  Message carries at least five image parts

=head1 DESCRIPTION

A handler that registers itself as the MIME-part handler for C<image/*> parts,
runs the C<tesseract> OCR engine on them, and injects the recognised text into
the message body, so ordinary body rules can match text that would otherwise be
hidden inside an image.

It also provides the C<imagetext> rule type, which matches a regular expression
specifically against the OCR'd image text:

  imagetext  RULE_NAME  /pattern/modifiers

These rules behave like C<body> rules and support the C<multiple> and
C<maxhits=N> tflags.  By default a rule stops at its first match.

=head1 TFLAGS

=over 4

=item multiple

Match the rule more than once (for use with meta rules counting hits).

=item maxhits=N

With C<multiple>, stop after N hits.

=back

=head1 CONFIGURATION

=over 4

=item image_tesseract_path /path/to/tesseract

Full path to the C<tesseract> executable.  If unset, the plugin looks for
C<tesseract> on the C<PATH>.  If it cannot be found OCR is disabled with a
warning, so C<--lint> never fails merely because the binary is absent.

=item image_ocr_lang eng

Language(s) passed to C<tesseract -l> (default C<eng>).

=item image_heif_dec_path /path/to/heif-dec

Full path to C<heif-dec> (from libheif), used to convert HEIF/HEIC images
to PNG before OCR, since tesseract cannot read HEIF natively.  If unset, the
plugin looks for C<heif-dec> on the C<PATH>, then for C<heif-convert>, the name
the tool carried before libheif 1.18 (some distributions still ship only one of
the two).  If neither is available, HEIF
images are skipped while all other image types are still OCR'd.  The real image
type is detected from the file's leading bytes, not its declared Content-Type,
so a HEIF image mislabelled as e.g. image/png is still handled.

=item image_ocr_min_width N    (default: 0)

Skip OCR for any image narrower than N pixels.  Small images (logos, icons,
spacers, tracking pixels) rarely contain readable text, so this avoids wasting
tesseract on them.  C<0> disables the check.  Dimensions are read from the image
header (PNG, JPEG, GIF, WebP, BMP); when they cannot be determined the image is
OCR'd anyway, so this is a best-effort optimisation, not an anti-evasion control.

=item image_ocr_min_height N   (default: 0)

As C<image_ocr_min_width>, but for image height.  C<0> disables the check.  An
image is skipped if it is below I<either> the minimum width I<or> the minimum
height.

=item image_ocr_max_pixels N   (default: 25000000)

Skip OCR for any image larger than N pixels (width times height).
The default, the same as C<pdf_max_image_pixels>, still admits a full-page A4 or
Letter scan at 400 DPI.  C<0> disables the check.  Dimensions are read from the
image data as for C<image_ocr_min_width>.  For a TIFF they are those of its
largest page.  For a GIF they are the larger of its screen and its image.  A
HEIF image is checked before conversion to PNG and again after it.

While the check is on, an image whose dimensions cannot be determined is not
OCR'd.  A message with an image that is not OCR'd for its size gets the
C<IMAGE_PIXEL_LIMIT_EXCEEDED> rule.  A GIF with more than one image is never
OCR'd, since tesseract does not read one.

=item image_zbarimg_path /path/to/zbarimg

Full path to the C<zbarimg> executable (from the ZBar project), used to decode
QR codes in images.  If unset, the plugin looks for C<zbarimg> on the C<PATH>.
QR decoding is enabled by the presence of C<zbarimg>, exactly as OCR is enabled
by C<tesseract>: if the binary cannot be found, QR decoding is silently skipped
(OCR and the rest still run) and C<--lint> never fails merely because ZBar is
not installed.  To turn QR decoding off, do not install ZBar (or leave
C<zbarimg> off the C<PATH>).  On most systems C<zbarimg> comes from a C<zbar> /
C<zbar-tools> package.

A QR code almost always encodes a URL; any URL decoded from one is added to the
message's URI list tagged with the type C<qr>, so it is checked by URIBLs and
C<uri> rules like any other URL.  Match it with a C<uri_detail> rule:

  uri_detail  HAS_QR_URI  type =~ /^qr$/
  describe    HAS_QR_URI  Message contains a QR code encoding a URL

=item image_qr_min_width N    (default: 80)

=item image_qr_min_height N   (default: 80)

Skip QR decoding for any image smaller than N pixels on the given axis.  A QR
code that can hold a URL needs enough modules (and pixels per module) that a
real one is not tiny, so this skips icons, spacers and tracking pixels without
missing genuine codes.  Dimensions are read from the image header; when they
cannot be determined the image is scanned anyway (fail open).  C<0> disables the
check.

=item image_qr_max_width N    (default: 4000)

=item image_qr_max_height N   (default: 4000)

Skip QR decoding for any image larger than N pixels on the given axis, bounding
the work C<zbarimg> does on a single high-resolution image.  C<0> disables the
upper limit.  As with the minimum, this fails open when dimensions are unknown.

=back

=cut

package Mail::SpamAssassin::Handler::Image;

use strict;
use warnings;
use re 'taint';

use Mail::SpamAssassin::Handler;
use Mail::SpamAssassin::Constants qw(RULENAME_RE IS_RULENAME);
use Mail::SpamAssassin::Logger qw(dbg info would_log);
use Mail::SpamAssassin::Timeout;
use File::Basename ();
use Mail::SpamAssassin::Util qw(untaint_var untaint_file_path
                                proc_status_ok exit_status_str compile_regexp);

our @ISA = qw(Mail::SpamAssassin::Handler);

my $RULENAME_RE = RULENAME_RE;

sub new {
  my ($class, $main) = @_;
  $class = ref($class) || $class;
  my $self = $class->SUPER::new($main);
  bless ($self, $class);

  $self->set_config($main->{conf});

  # Register as the handler for every image type, and an eval rule to query the
  # result.
  $self->register_handler('image/*', 'handle_image');
  $self->register_eval_rule('check_image_text_ratio',
                            $Mail::SpamAssassin::Conf::TYPE_BODY_EVALS);
  $self->register_eval_rule('check_image_aspect_ratio',
                            $Mail::SpamAssassin::Conf::TYPE_BODY_EVALS);
  $self->register_eval_rule('check_image_pixel_count',
                            $Mail::SpamAssassin::Conf::TYPE_BODY_EVALS);
  $self->register_eval_rule('check_image_word_count',
                            $Mail::SpamAssassin::Conf::TYPE_BODY_EVALS);
  $self->register_eval_rule('check_image_count',
                            $Mail::SpamAssassin::Conf::TYPE_BODY_EVALS);

  return $self;
}

sub set_config {
  my ($self, $conf) = @_;
  my @cmds = (
    {
      setting => 'image_tesseract_path',
      is_admin => 1,
      default => '',
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
    },
    {
      setting => 'image_ocr_lang',
      is_admin => 1,
      default => 'eng',
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
    },
    {
      setting => 'image_heif_dec_path',
      is_admin => 1,
      default => '',
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
    },
    {
      setting => 'image_ocr_min_width',
      is_admin => 1,
      default => 0,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      setting => 'image_ocr_min_height',
      is_admin => 1,
      default => 0,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      setting => 'image_ocr_max_pixels',
      is_admin => 1,
      default => 25_000_000,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      setting => 'image_zbarimg_path',
      is_admin => 1,
      default => '',
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
    },
    {
      setting => 'image_qr_min_width',
      is_admin => 1,
      default => 80,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      setting => 'image_qr_min_height',
      is_admin => 1,
      default => 80,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      setting => 'image_qr_max_width',
      is_admin => 1,
      default => 4000,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      setting => 'image_qr_max_height',
      is_admin => 1,
      default => 4000,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_NUMERIC,
    },
    {
      # imagetext RULENAME /pattern/modifiers
      # Define a rule that matches against text OCR'd from images.  The compiled
      # regex is stored and run later (finish_parsing_end builds the match loop);
      # here we only record it and register an empty test so scores and --lint
      # work.
      setting => 'imagetext',
      is_priv => 1,
      type => $Mail::SpamAssassin::Conf::CONF_TYPE_STRING,
      code => sub {
        my ($self, $key, $value, $line) = @_;
        if ($value !~ /^(${RULENAME_RE})\s+(.+)$/) {
          return $Mail::SpamAssassin::Conf::INVALID_VALUE;
        }
        my ($name, $pattern) = ($1, $2);
        my ($re, $err) = compile_regexp($pattern, 1);
        if (!$re) {
          dbg("image: invalid imagetext regexp for $name '$pattern': $err");
          return $Mail::SpamAssassin::Conf::INVALID_VALUE;
        }
        $conf->{imagetext_rules}->{$name} = $re;
        $self->{parser}->add_test($name, undef,
          $Mail::SpamAssassin::Conf::TYPE_EMPTY_TESTS);
      },
    },
  );
  $conf->{parser}->register_commands(\@cmds);
}

# After config is fully parsed, compile all imagetext rules into a single sub
# (_run_imagetext_rules) so the per-rule match loops run as compiled code,
# mirroring how native body rules are built.  Each default rule stops at its
# first hit (if + last); "multiple" rules scan with /g and honour maxhits=N.
sub finish_parsing_end {
  my ($self, $opts) = @_;
  my $conf = $opts->{conf};

  return unless exists $conf->{imagetext_rules};

  my $would_log = would_log('dbg');

  # Rule names are handed to the generated code as data (@rule_names,
  # indexed by $loopid) and never pasted into its source text.
  my @rule_names;
  my $eval = <<'EOF';
package Mail::SpamAssassin::Handler::Image;

sub _run_imagetext_rules {
    my ($self, $opts) = @_;
    my $pms = $opts->{permsgstatus};
    my ($test_qr, $hits);

    my $image_text = $self->_get_image_text($pms);
    return unless @$image_text;

EOF

  my $loopid = 0;
  foreach my $name (keys %{$conf->{imagetext_rules}}) {
    # defence in depth: only valid rule names, even though the name is
    # passed to the generated code as data
    if ($name !~ IS_RULENAME) {
      dbg("image: skipping imagetext rule with invalid name: $name");
      next;
    }
    $loopid++;
    $rule_names[$loopid] = $name;
    my $tflags = $conf->{tflags}->{$name} || '';

    my ($dbg_running_rule, $dbg_ran_rule) = ('', '');
    if ($would_log) {
      $dbg_running_rule = qq(dbg("running rule \$rule_names[$loopid]"););
      $dbg_ran_rule = qq(dbg(qq(ran rule \$rule_names[$loopid] ======> got hit "\$match")););
    }

    my $ifwhile   = 'if';
    my $last      = 'last;';
    my $modifiers = 'p';
    my $init_hits = '';

    if ($tflags =~ /\bmultiple\b/) {
      $ifwhile = 'while';
      $modifiers .= 'g';
      if ($tflags =~ /\bmaxhits=(\d+)\b/) {
        $init_hits = "\$hits = 0;";
        $last = "last rule_$loopid if ++\$hits >= $1;";
      } else {
        $last = '';
      }
    }

    $eval .= <<"EOF";
    $dbg_running_rule
    \$test_qr = \$pms->{conf}->{imagetext_rules}->{\$rule_names[$loopid]};
    $init_hits
    rule_$loopid: foreach my \$line (\@\$image_text) {
        $ifwhile ( \$line =~ /\$test_qr/$modifiers ) {
            my \$match = defined \${^MATCH} ? \${^MATCH} : '<negative match>';
            $dbg_ran_rule
            \$pms->got_hit(\$rule_names[$loopid], 'IMAGETEXT: ', 'ruletype' => 'body');
            $last
        }
    }
EOF
  }

  $eval .= "}\n";

  # The generated sub replaces the no-op _run_imagetext_rules placeholder below.
  no warnings 'redefine';
  eval untaint_var($eval);
  if ($@) {
    die("image: error compiling imagetext rules: $@");
  }
}

# Real implementation is compiled in by finish_parsing_end; this is the no-op
# used when no imagetext rules are configured.
sub _run_imagetext_rules { }

sub parsed_metadata {
  my ($self, $opts) = @_;
  $self->_run_imagetext_rules($opts);
}

# The text source for imagetext rules: the per-image OCR text that handle_image
# stashed on $pms (in document order).  Cached per scan.
sub _get_image_text {
  my ($self, $pms) = @_;
  return $pms->{plugins}{Image}{text} || [];
}

# handle_image($node, $pms): OCR one image part.  Inject any recognised text via
# set_rendered() and accumulate the per-message OCR image and word counts (used
# by check_image_text_ratio).  Produces no child parts.
sub handle_image {
  my ($self, $node, $pms) = @_;

  my $data = $node->decode;
  return [] unless defined $data && length $data;

  # Count every image part reaching the handler (used by check_image_count),
  # before any type/size/OCR gate below -- the tally is a true total of image
  # parts, independent of whether dimensions parse or OCR runs.
  $pms->{plugins}{Image}{image_count}++;

  # The image bytes can be large, so pass them by reference throughout (avoids
  # copying the whole scalar into each helper's @_).
  my $dataref = \$data;

  # Identify the real type and dimensions from the bytes (not the declared
  # Content-Type, which spammers mislabel).  One parse feeds the dimension
  # record, the OCR size gate and the HEIF check.
  my ($type, $w, $h) = $self->_image_info($dataref);

  # Record the dimensions for check_image_aspect_ratio.  Done before the OCR
  # early-returns below so geometry rules work even when tesseract is absent or
  # the image is too small/unreadable to OCR -- parsing the header costs nothing
  # extra, we already did it.
  if (defined $w && defined $h && $w > 0 && $h > 0) {
    push @{$pms->{plugins}{Image}{dims}},
         { type => $type, w => $w, h => $h };
    dbg("image: %s is %dx%d pixels", $type // '?', $w, $h);
  }

  # Type gate: only process bytes we positively identify as a raster format our
  # external tools (tesseract, zbarimg) can read.  An undef type means the bytes
  # are not one of our known rasters -- most importantly image/svg+xml (XML, not
  # a bitmap), which reaches this image/* handler when no SVG handler is loaded,
  # but also unknown or corrupt blobs.  Feeding any of those to an image tool is
  # a wasted fork (and can emit junk), so skip them here, once, for both QR and
  # OCR.  ($w/$h may still be undef for a recognised type -- e.g. HEIF, whose
  # dimensions come from the converted PNG -- so gate on $type only.)
  if (!defined $type) {
    dbg("image: skipping, unrecognised image format (type %s)",
        $node->{type} // '?');
    return [];
  }

  # Work out which consumers will actually run before doing any shared work.
  # QR decoding and OCR are independent -- a host may have zbarimg but not
  # tesseract (or vice versa) -- so if neither is available there is nothing to
  # do, and in particular no HEIF conversion to pay for.
  my $zbarimg   = $self->_zbarimg($pms->{conf});
  my $tesseract = $self->_tesseract($pms->{conf});
  return [] unless $zbarimg || $tesseract;

  # HEIF/HEIC must be converted to PNG before either tool can read it.
  # _heif_to_png returns a ref to the converted bytes, which becomes the new
  # source for both QR decoding and OCR.  Done once and shared.
  if (($type // '') eq 'heif') {
    my $pngref = $self->_heif_to_png($pms, $dataref);
    return [] unless defined $pngref;   # no converter, or conversion failed
    $dataref = $pngref;
    # The size read from the HEIF file is what the file declares; this is the
    # size of what the converter made of it.  Re-check against the pixel cap
    # before either tool reads the converted PNG.
    my (undef, $pw, $ph) = $self->_image_info($dataref);
    return [] if $self->_over_max_pixels($pms, $pw, $ph);
  }

  # Both zbarimg and tesseract read the image from a file on the command line,
  # so the bytes must land on disk.  Spill them to a single secure temp file
  # ONCE here and hand the path to both tools, rather than each helper writing
  # its own copy -- this halves the disk I/O (and the tmpfile churn) when QR and
  # OCR both run on the same image.  handle_image owns the file and removes it.
  my $img_file = $self->_spill_to_tmpfile($pms, $dataref);
  return [] unless defined $img_file;

  # QR decoding runs first and independently of tesseract.  Any URL found in a
  # QR code is fed into the URI machinery so URIBL and uri rules see it -- this
  # is the core anti-"quishing" value.
  $self->_scan_qr($node, $pms, $img_file, $w, $h) if $zbarimg;

  if (!$tesseract) {
    unlink($img_file);
    return [];
  }

  # Size gate: skip OCR for images too small to plausibly hold readable text
  # (logos, icons, spacers, tracking pixels).  Fail open when dimensions are
  # unknown, so an unmeasurable format can't be used to dodge OCR.
  my $minw = $pms->{conf}->{image_ocr_min_width}  || 0;
  my $minh = $pms->{conf}->{image_ocr_min_height} || 0;
  if (($minw || $minh) && defined $w && defined $h) {
    if (($minw && $w < $minw) || ($minh && $h < $minh)) {
      dbg("image: skipping OCR, %dx%d below min %dx%d", $w, $h, $minw, $minh);
      unlink($img_file);
      return [];
    }
  }
  # ...and images too large to decode safely, or of unknown size (see
  # _over_max_pixels).
  return [] if $self->_over_max_pixels($pms, $w, $h);

  my $text = $self->_ocr($pms, $img_file, $node->{type});
  unlink($img_file);
  return [] unless defined $text;

  # Normalise: collapse the trailing whitespace tesseract emits.
  $text =~ s/\s+\z//;
  return [] unless length $text;

  # Render the text under the part's own (image) type, not the default
  # text/plain.  This mirrors ExtractText: it keeps the body-text assembly from
  # discarding the OCR text as a "text attachment" when the image carried
  # Content-Disposition: attachment (the common case for image attachments) --
  # that skip only fires for rendered types matching text/*.
  $node->set_rendered($text, $node->effective_type);
  # Accumulate per-message OCR image and word counts (used by
  # check_image_text_ratio to spot a mostly-text "image").
  my $word_count = 0;
  $word_count++ while $text =~ /\S+/g;
  $pms->{plugins}{Image}{ocr_image_count}++;
  $pms->{plugins}{Image}{ocr_word_count} += $word_count;
  # Stash the text for imagetext rules (see _run_imagetext_rules); one entry per
  # OCR'd image, in document order.
  push @{$pms->{plugins}{Image}{text}}, $text;
  dbg("image: OCR'd %d bytes (%d words) of text from %s",
      length $text, $word_count, $node->{type} || '?');

  return [];
}

# Pixel cap: true (after logging) if the image is larger than
# image_ocr_max_pixels or its size is unknown.  The size that _image_info
# reads and the size that tesseract decodes come from two readers of the same
# bytes, so an image that _image_info cannot measure is not passed on.
sub _over_max_pixels {
  my ($self, $pms, $w, $h) = @_;
  my $maxpx = $pms->{conf}->{image_ocr_max_pixels} || 0;
  return 0 unless $maxpx > 0;
  if (!defined $w || !defined $h) {
    dbg("image: skipping OCR, size unknown");
  } elsif ($w * $h > $maxpx) {
    dbg("image: skipping OCR, %dx%d exceeds max %d pixels", $w, $h, $maxpx);
  } else {
    return 0;
  }
  $pms->{msg}->{image_pixel_limit_exceeded} = 1;
  return 1;
}

# Resolve the tesseract binary lazily, on first use, and cache the result.
# Deferred out of new() on purpose: the plugin is constructed during config
# parsing, possibly BEFORE image_tesseract_path has been seen, so reading config
# in new() would be order-dependent.  By first handle_image() time all config is
# parsed.  Returns the path, or undef (OCR then no-ops) if unavailable.
sub _tesseract {
  my ($self, $conf) = @_;
  return $self->{tesseract} if exists $self->{tesseract};
  $self->{tesseract} = $self->_resolve_binary(
    'tesseract', $conf->{image_tesseract_path}, 'tesseract',
    'Image disabled, tesseract executable not found (set image_tesseract_path)');
  return $self->{tesseract};
}

# heif-dec turns HEIC/HEIF (which tesseract/leptonica can't read) into PNG.
# The tool was named heif-convert before libheif 1.18 and is still installed
# under that name on some platforms, so try the canonical name first and fall
# back to the old one.  Optional: if absent, HEIF images are simply skipped,
# everything else still OCRs.  Resolved lazily and cached, like tesseract.
sub _heif_convert {
  my ($self, $conf) = @_;
  return $self->{heif_convert} if exists $self->{heif_convert};
  $self->{heif_convert} = $self->_resolve_binary(
    'heif-dec', $conf->{image_heif_dec_path},
    ['heif-dec', 'heif-convert'], undef);
  return $self->{heif_convert};
}

# zbarimg (from ZBar) decodes QR codes (and other barcodes) in an image.
# Optional: if absent, QR decoding is simply skipped and everything else still
# runs -- so --lint never fails merely because zbar is not installed.  Resolved
# lazily and cached, like tesseract and heif-dec.
sub _zbarimg {
  my ($self, $conf) = @_;
  return $self->{zbarimg} if exists $self->{zbarimg};
  $self->{zbarimg} = $self->_resolve_binary(
    'zbarimg', $conf->{image_zbarimg_path}, 'zbarimg', undef);
  return $self->{zbarimg};
}

# Resolve an external binary: explicit config path first, else search PATH for
# each candidate name in turn (a tool may be renamed between releases, e.g.
# heif-convert -> heif-dec).  Returns the untainted path or undef.  $warn_msg,
# if set, is warned once when the binary is missing (used for the required
# tesseract; omitted for optional converters, which fail quietly).
sub _resolve_binary {
  my ($self, $label, $cfg_path, $exes, $warn_msg) = @_;
  my $path = $cfg_path;
  if (!defined $path || $path eq '') {
    for my $exe (ref $exes ? @$exes : $exes) {
      $path = Mail::SpamAssassin::Util::find_executable_in_env_path($exe);
      last if defined $path && -x $path;
    }
  }
  if (defined $path && -x $path) {
    $path = untaint_file_path($path);
    dbg("image: using $label at $path");
    return $path;
  }
  warn "image: $warn_msg\n" if defined $warn_msg;
  dbg("image: $label not found, related conversions disabled")
    if !defined $warn_msg;
  return;
}

# Write the decoded image bytes to a single secure temp file and return its
# untainted path (or undef on failure).  zbarimg and tesseract each read the
# image from a file argument, so handle_image spills once here and passes the
# path to both -- avoiding a second identical write when QR and OCR both run.
# The caller owns the file and must unlink it.
sub _spill_to_tmpfile {
  my ($self, $pms, $dataref) = @_;
  my ($tmp_file, $tmp_fh) = Mail::SpamAssassin::Util::secure_tmpfile();
  if (!$tmp_file) {
    dbg("image: failed to create a temporary file");
    return;
  }
  print $tmp_fh $$dataref;
  close($tmp_fh);
  return untaint_file_path($tmp_file);
}

# Identify an image's real type and pixel dimensions from its leading bytes.
# The declared Content-Type / filename extension is attacker-controlled and
# routinely mismatched to dodge OCR, so we read the bytes directly.  Takes a
# scalar ref to the (possibly large) bytes to avoid copying.  Returns
# ($type, $width, $height):
#   $type   - 'png'/'jpeg'/'gif'/'webp'/'bmp'/'heif', or undef if unrecognized
#             or a GIF with more than one image.
#   $width  - pixels, or undef if not parseable (a corrupt/truncated header, a
#   $height   TIFF with a page that cannot be measured).  For a TIFF they are
#             those of the largest page, for a HEIF file those of the largest
#             image it declares.
# Byte offsets adapted from Plugin::ImageInfo; defensive throughout.
sub _image_info {
  my ($self, $dataref) = @_;
  my $len = defined $$dataref ? length $$dataref : 0;
  return (undef, undef, undef) unless $len >= 16;

  # PNG: 8-byte signature, then IHDR with width/height as big-endian uint32.
  if (substr($$dataref, 0, 8) eq "\x89PNG\x0d\x0a\x1a\x0a") {
    my ($w, $h) = unpack('NN', substr($$dataref, 16, 8));
    return ('png', ($w && $h) ? ($w, $h) : (undef, undef));
  }

  # GIF: "GIF87a"/"GIF89a", then the screen's width/height as little-endian
  # uint16.  The image that follows has a size of its own, which is what a
  # decoder allocates, so take the larger of the two.
  if (substr($$dataref, 0, 6) =~ /^GIF8[79]a$/) {
    my ($w, $h) = unpack('vv', substr($$dataref, 6, 4));
    my ($iw, $ih, $more) = _gif_image_size($dataref);
    # leptonica decodes every image of a GIF, then reads none of a file that
    # has more than one
    return (undef, undef, undef) if $more;
    return ('gif', undef, undef) unless $w && $h && $iw && $ih;
    return ('gif', $iw * $ih > $w * $h ? ($iw, $ih) : ($w, $h));
  }

  # JPEG: SOI (FFD8), then walk segments to a Start-Of-Frame marker, whose
  # payload is precision(1) height(2 BE) width(2 BE).
  if (substr($$dataref, 0, 2) eq "\xFF\xD8") {
    my $pos = 2;
    while ($pos + 4 <= $len) {
      # a marker may have any number of fill bytes (FF) in front of it
      pos($$dataref) = $pos;
      $pos = pos($$dataref) - 1 if $$dataref =~ /\G\xFF+/g;
      pos($$dataref) = undef;
      my ($ff, $mark, $seg) = unpack('CCn', substr($$dataref, $pos, 4));
      last if $ff != 0xFF || $mark == 0xDA || $mark == 0xD9 || $seg < 2;
      if ( ($mark >= 0xC0 && $mark <= 0xC3) || ($mark >= 0xC5 && $mark <= 0xC7) ||
           ($mark >= 0xC9 && $mark <= 0xCB) || ($mark >= 0xCD && $mark <= 0xCF) ) {
        last if $pos + 9 > $len;
        my (undef, $h, $w) = unpack('Cnn', substr($$dataref, $pos + 4, 5));
        return ('jpeg', ($w && $h) ? ($w, $h) : (undef, undef));
      }
      $pos += 2 + $seg;   # 2-byte marker + segment length (which includes itself)
    }
    return ('jpeg', undef, undef);
  }

  # WebP: "RIFF"...."WEBP", then a chunk fourcc selecting the dimension layout.
  if (substr($$dataref, 0, 4) eq 'RIFF' && substr($$dataref, 8, 4) eq 'WEBP') {
    my $fourcc = substr($$dataref, 12, 4);
    if ($fourcc eq 'VP8 ' && $len >= 30) {       # lossy
      my ($w, $h) = unpack('vv', substr($$dataref, 26, 4));
      $w &= 0x3fff; $h &= 0x3fff;
      return ('webp', ($w && $h) ? ($w, $h) : (undef, undef));
    }
    if ($fourcc eq 'VP8L' && $len >= 25) {       # lossless
      my $b = unpack('V', substr($$dataref, 21, 4));
      my $w = ($b & 0x3fff) + 1;
      my $h = (($b >> 14) & 0x3fff) + 1;
      return ('webp', $w, $h);
    }
    if ($fourcc eq 'VP8X' && $len >= 30) {       # extended
      my $wb = substr($$dataref, 24, 3) . "\x00";
      my $hb = substr($$dataref, 27, 3) . "\x00";
      my $w = unpack('V', $wb) + 1;
      my $h = unpack('V', $hb) + 1;
      return ('webp', $w, $h);
    }
    return ('webp', undef, undef);
  }

  # BMP: "BM", width/height as little-endian int32 (height may be negative for
  # top-down bitmaps).
  if (substr($$dataref, 0, 2) eq 'BM' && $len >= 26) {
    my $w = unpack('l<', substr($$dataref, 18, 4));
    my $h = unpack('l<', substr($$dataref, 22, 4));
    $w = abs $w; $h = abs $h;
    return ('bmp', ($w && $h) ? ($w, $h) : (undef, undef));
  }

  # TIFF: "II\x2a\x00" (little-endian) or "MM\x00\x2a" (big-endian), then the
  # offset of the first IFD.  Dimensions come from the ImageWidth (256) and
  # ImageLength (257) tags, which may be SHORT or LONG.  Every IFD is read,
  # since tesseract reads every page: the dimensions returned are those of the
  # largest page.
  if (substr($$dataref, 0, 4) eq "II\x2a\x00" ||
      substr($$dataref, 0, 4) eq "MM\x00\x2a") {
    my $le = substr($$dataref, 0, 2) eq 'II';
    my $ifd = unpack($le ? 'V' : 'N', substr($$dataref, 4, 4));
    my ($w, $h, %seen);
    # Guard every read against a truncated or bogus offset; a malformed TIFF must
    # fall through as a known type with unknown dimensions, not die.  So must
    # one with a page that cannot be measured, with over 64 pages or with a
    # loop in its chain of IFDs.
    while ($ifd) {
      return ('tiff', undef, undef)
        if $ifd < 8 || $ifd + 2 > $len || $seen{$ifd}++ || scalar(keys %seen) > 64;
      my $count = unpack($le ? 'v' : 'n', substr($$dataref, $ifd, 2));
      my ($pw, $ph);
      for my $i (0 .. ($count > 512 ? 512 : $count) - 1) {   # sanity cap on entries to walk
        my $e = $ifd + 2 + $i * 12;
        last if $e + 12 > $len;
        my ($tag, $type) = unpack($le ? 'vv' : 'nn', substr($$dataref, $e, 4));
        next unless $tag == 256 || $tag == 257;
        # SHORT (3) sits in the low half of the value field; LONG (4) fills it.
        my $v = $type == 3 ? unpack($le ? 'v' : 'n', substr($$dataref, $e + 8, 2))
              : $type == 4 ? unpack($le ? 'V' : 'N', substr($$dataref, $e + 8, 4))
              : undef;
        next unless defined $v;
        $tag == 256 ? ($pw = $v) : ($ph = $v);
        last if defined $pw && defined $ph;
      }
      return ('tiff', undef, undef) unless $pw && $ph;
      ($w, $h) = ($pw, $ph) if !defined $w || $pw * $ph > $w * $h;
      # the offset of the next IFD follows the entries; 0 ends the chain
      my $next = $ifd + 2 + $count * 12;
      $ifd = $next + 4 <= $len ? unpack($le ? 'V' : 'N', substr($$dataref, $next, 4)) : 0;
    }
    return ('tiff', ($w && $h) ? ($w, $h) : (undef, undef));
  }

  # ISO-BMFF / HEIF: bytes 4-7 are 'ftyp', bytes 8-11 a brand code.  Identified
  # for conversion.  Each image in the file declares its size in an 'ispe'
  # property: version and flags (0), then width and height as big-endian
  # uint32.  The dimensions returned are those of the largest.
  if (substr($$dataref, 4, 4) eq 'ftyp') {
    my $brand = substr($$dataref, 8, 4);
    if ($brand =~ /^(?:heic|heix|hevc|hevx|heim|heis|hevm|hevs|
                       mif1|msf1|heif)$/x) {
      my ($w, $h);
      while ($$dataref =~ /ispe\0\0\0\0(.{8})/sg) {
        my ($iw, $ih) = unpack('NN', $1);
        ($w, $h) = ($iw, $ih) if !defined $w || $iw * $ih > $w * $h;
      }
      return ('heif', ($w && $h) ? ($w, $h) : (undef, undef));
    }
  }

  return (undef, undef, undef);
}

# The width and height of a GIF's first image, then a true value if another
# image follows it.  Nothing if the file has no image or does not parse.
# Nothing either for a file of over a million data blocks: they hold up to
# 255 bytes each.
sub _gif_image_size {
  my ($dataref) = @_;
  my $len = length $$dataref;
  my $blocks = 0;
  my $flags = ord(substr($$dataref, 10, 1));
  # header and screen descriptor, then the global colour table if there is one
  my $pos = 13 + ($flags & 0x80 ? 3 * (2 << ($flags & 7)) : 0);
  my ($w, $h);
  while ($pos < $len) {
    my $c = substr($$dataref, $pos, 1);
    last if $c eq ';';                 # trailer
    if ($c eq '!') {                   # extension: a label, then data blocks
      $pos += 2;
    } elsif ($c eq ',') {              # image descriptor
      return ($w, $h, 1) if defined $w;
      return if $pos + 10 > $len;
      ($w, $h, my $f) = unpack('x5 v v C', substr($$dataref, $pos, 10));
      # descriptor, local colour table if there is one, LZW code size
      $pos += 10 + ($f & 0x80 ? 3 * (2 << ($f & 7)) : 0) + 1;
    } else {
      return;
    }
    # data blocks: a length byte and that many bytes each, ended by a length of 0
    while ($pos < $len && (my $n = ord(substr($$dataref, $pos, 1)))) {
      return if ++$blocks > 1_000_000;
      $pos += 1 + $n;
    }
    $pos++;
  }
  return ($w, $h);
}

# Run tesseract on the image file, mirroring ExtractText's invocation: run
# "tesseract <file> - -l <lang>" and read the recognised text from the pipe.
# $img_file is the shared temp file handle_image already wrote; this sub does
# not create or remove it.  Returns the text, or undef on failure.
sub _ocr {
  my ($self, $pms, $img_file, $type) = @_;

  my $conf = $pms->{conf} || $self->{main}->{conf};
  my $lang = $conf->{image_ocr_lang} || 'eng';
  my $secs = $conf->{handler_time_limit} || 10;

  my ($err_file, $pid, $resp, $errno);

  Mail::SpamAssassin::PerMsgStatus::enter_helper_run_mode($pms);

  # tesseract uses OpenMP; one thread keeps it from fighting the MTA for cores.
  local $ENV{OMP_THREAD_LIMIT} = 1;

  my $timer = Mail::SpamAssassin::Timeout->new(
    { secs => $secs, deadline => $pms->{master_deadline} });

  my $err = $timer->run_and_catch(sub {
    local $SIG{PIPE} = sub { die "__brokenpipe__ignore__\n" };

    ($err_file, my $err_fh) = Mail::SpamAssassin::Util::secure_tmpfile();
    $err_file or die "failed to create a temporary file\n";
    close($err_fh);
    $err_file = untaint_file_path($err_file);

    # tesseract <imagefile> <outputbase> ...; outputbase "-" means stdout.
    my @cmd = ($self->{tesseract}, $img_file, '-',
               '-l', untaint_var($lang), '-c', 'page_separator=');

    $pid = Mail::SpamAssassin::Util::helper_app_pipe_open(
             *IMAGE_OCR, undef, ">$err_file", @cmd);
    $pid or die "$!\n";

    my ($inbuf, $nread);
    $resp = '';
    while ($nread = read(IMAGE_OCR, $inbuf, 8192)) { $resp .= $inbuf }
    defined $nread or die "error reading from pipe: $!\n";

    $errno = 0;
    close IMAGE_OCR or $errno = $!;

    if (proc_status_ok($?, $errno)) {
      dbg("image: tesseract [%s] finished successfully", $pid);
    } else {
      dbg("image: tesseract [%s] finished: %s",
          $pid, exit_status_str($?, $errno));
    }
  });

  # Reap a stale child if the timer fired mid-run.
  if (defined(fileno(*IMAGE_OCR))) {
    if ($pid) {
      kill('TERM', $pid)
        and dbg("image: killed stale tesseract [$pid]");
    }
    close IMAGE_OCR or 1;
  }

  Mail::SpamAssassin::PerMsgStatus::leave_helper_run_mode($pms);

  # The input image file is owned and removed by handle_image, not here.
  my $err_resp = (defined $err_file && -s $err_file) ?
    do { open(my $efh, '<', $err_file); local $/; my $e = <$efh>;
         close($efh); $e; } : '';
  unlink($err_file) if defined $err_file;

  if ($err) {
    if ($err =~ /__brokenpipe__ignore__/) {
      dbg("image: tesseract broken pipe, ignoring");
    } elsif ($timer->timed_out) {
      dbg("image: tesseract timed out after ${secs}s");
    } else {
      chomp(my $e = $err);
      info("image: tesseract error: %s", $e);
    }
    return;
  }

  return $resp;
}

# Decode any QR codes in one image and feed URL payloads into the URI machinery.
# The caller invokes this only when zbarimg is available; it applies a min/max
# pixel size gate (QR codes carrying a URL are neither tiny nor need to be huge;
# the max gate keeps a single high-res photo from making zbarimg chew through
# millions of pixels).  $w/$h are the header dimensions already parsed by
# handle_image; when unknown the size gate fails open.  $img_file is the shared
# temp file handle_image wrote (and will remove).  Produces no return value.
sub _scan_qr {
  my ($self, $node, $pms, $img_file, $w, $h) = @_;

  my $conf = $pms->{conf};

  # Size gate.  Below the minimum a QR holding a URL cannot plausibly resolve;
  # above the maximum we skip to bound decode cost.  Both fail open when the
  # dimensions could not be read (so an unmeasurable format is still scanned).
  my $minw = $conf->{image_qr_min_width}  || 0;
  my $minh = $conf->{image_qr_min_height} || 0;
  my $maxw = $conf->{image_qr_max_width}  || 0;
  my $maxh = $conf->{image_qr_max_height} || 0;
  if (defined $w && defined $h) {
    if (($minw && $w < $minw) || ($minh && $h < $minh)) {
      dbg("image: skipping QR, %dx%d below min %dx%d", $w, $h, $minw, $minh);
      return;
    }
    if (($maxw && $w > $maxw) || ($maxh && $h > $maxh)) {
      dbg("image: skipping QR, %dx%d above max %dx%d", $w, $h, $maxw, $maxh);
      return;
    }
  }

  my $payloads = $self->_qr_decode($pms, $img_file);
  return unless $payloads && @$payloads;

  foreach my $payload (@$payloads) {
    # QR codes encode arbitrary text; only URLs are useful to the URI engine.
    next unless $payload =~ m{^[a-z][a-z0-9+.-]*://}i;
    $pms->add_uri_detail_list($payload, { qr => 1 }, 'QR');
    dbg("image: QR decoded %s from %s", $payload, $node->{type} || '?');
  }
}

# Run zbarimg on the decoded image bytes, mirroring _ocr's invocation: write the
# bytes to a secure temp file, run "zbarimg -q -D <file>", read the decoded
# symbols from the pipe.  Returns an arrayref of QR-code payloads (possibly
# empty), or undef on error.
#
# zbarimg prints one line per symbol as "<SYMBOLOGY>:<data>", e.g.
# "QR-Code:https://example.com/".  We keep only QR-Code lines.  Its exit status
# is 4 when no barcode was found -- a normal outcome, not an error -- so 0 and 4
# are both treated as success (see ExtractText.pm, which does the same).
#
# We feed zbarimg the raw image bytes.  A binarisation pre-pass (quantise to 2
# colours, greyscale, contrast-stretch -- e.g. via Image::Magick) measurably
# lifts the decode rate on heavily *noisy* QR images (observed ~2/5 -> 5/5 in
# testing) and never hurts, but modern zbarimg decodes realistic degradations
# (JPEG, downscale, low contrast, rotation, perspective) unaided, so the pre-pass
# is deliberately omitted here to avoid a heavy optional dependency.  It is the
# obvious lever if noisy-image recall ever proves insufficient in the field.
sub _qr_decode {
  my ($self, $pms, $img_file) = @_;

  my $conf = $pms->{conf} || $self->{main}->{conf};
  my $secs = $conf->{handler_time_limit} || 10;

  my ($err_file, $pid, $resp, $errno);

  Mail::SpamAssassin::PerMsgStatus::enter_helper_run_mode($pms);

  my $timer = Mail::SpamAssassin::Timeout->new(
    { secs => $secs, deadline => $pms->{master_deadline} });

  my $err = $timer->run_and_catch(sub {
    local $SIG{PIPE} = sub { die "__brokenpipe__ignore__\n" };

    ($err_file, my $err_fh) = Mail::SpamAssassin::Util::secure_tmpfile();
    $err_file or die "failed to create a temporary file\n";
    close($err_fh);
    $err_file = untaint_file_path($err_file);

    # -q: quiet (no statistics); -D: do not display the image.
    my @cmd = ($self->{zbarimg}, '-q', '-D', $img_file);

    $pid = Mail::SpamAssassin::Util::helper_app_pipe_open(
             *IMAGE_QR, undef, ">$err_file", @cmd);
    $pid or die "$!\n";

    my ($inbuf, $nread);
    $resp = '';
    while ($nread = read(IMAGE_QR, $inbuf, 8192)) { $resp .= $inbuf }
    defined $nread or die "error reading from pipe: $!\n";

    $errno = 0;
    close IMAGE_QR or $errno = $!;

    # Exit 0 = symbols found; exit 4 = no barcode found (both fine).
    if (proc_status_ok($?, $errno, 0, 4)) {
      dbg("image: zbarimg [%s] finished successfully", $pid);
    } else {
      dbg("image: zbarimg [%s] finished: %s",
          $pid, exit_status_str($?, $errno));
    }
  });

  # Reap a stale child if the timer fired mid-run.
  if (defined(fileno(*IMAGE_QR))) {
    if ($pid) {
      kill('TERM', $pid)
        and dbg("image: killed stale zbarimg [$pid]");
    }
    close IMAGE_QR or 1;
  }

  Mail::SpamAssassin::PerMsgStatus::leave_helper_run_mode($pms);

  # The input image file is owned and removed by handle_image, not here.
  unlink($err_file) if defined $err_file;

  if ($err) {
    if ($err =~ /__brokenpipe__ignore__/) {
      dbg("image: zbarimg broken pipe, ignoring");
    } elsif ($timer->timed_out) {
      dbg("image: zbarimg timed out after ${secs}s");
    } else {
      chomp(my $e = $err);
      info("image: zbarimg error: %s", $e);
    }
    return;
  }

  # zbarimg prefixes each decoded symbol with its symbology name; keep QR codes.
  my @payloads;
  foreach my $line (split /\r?\n/, $resp) {
    push @payloads, $1 if $line =~ /^QR-Code:(.*)$/;
  }
  return \@payloads;
}

# Convert HEIF/HEIC bytes to PNG with heif-dec.  Unlike tesseract,
# heif-dec writes to an output FILE rather than stdout, so we run it to a
# second temp file and read the PNG bytes back.  Returns the PNG bytes, or undef
# if no converter is available or the conversion fails.
sub _heif_to_png {
  my ($self, $pms, $dataref) = @_;

  my $conf = $pms->{conf} || $self->{main}->{conf};
  my $convert = $self->_heif_convert($conf);
  if (!$convert) {
    dbg("image: cannot OCR HEIF, heif-dec/heif-convert not available");
    return;
  }
  my $secs = $conf->{handler_time_limit} || 10;

  my ($in_file, $out_file, $err_file, $pid, $errno, $png);

  Mail::SpamAssassin::PerMsgStatus::enter_helper_run_mode($pms);

  my $timer = Mail::SpamAssassin::Timeout->new(
    { secs => $secs, deadline => $pms->{master_deadline} });

  my $err = $timer->run_and_catch(sub {
    local $SIG{PIPE} = sub { die "__brokenpipe__ignore__\n" };

    ($in_file, my $in_fh) = Mail::SpamAssassin::Util::secure_tmpfile();
    $in_file or die "failed to create a temporary file\n";
    print $in_fh $$dataref;
    close($in_fh);
    # heif-dec (libheif) infers the input format from the filename
    # extension, and secure_tmpfile() produces extensionless names -- so give it
    # a .heic name (a rename within the same secure tmpdir keeps our ownership).
    my $heic_in = "$in_file.heic";
    rename($in_file, $heic_in) or die "cannot rename temp file: $!\n";
    $in_file = untaint_file_path($heic_in);

    # heif-dec picks the OUTPUT format from the extension too, so name it
    # .png.  We made the file with secure_tmpfile() to reserve the name, then
    # rename to add the extension (heif-dec overwrites it).
    ($out_file, my $out_fh) = Mail::SpamAssassin::Util::secure_tmpfile();
    $out_file or die "failed to create a temporary file\n";
    close($out_fh);
    my $png_out = "$out_file.png";
    rename($out_file, $png_out) or die "cannot rename temp file: $!\n";
    $out_file = untaint_file_path($png_out);

    ($err_file, my $err_fh) = Mail::SpamAssassin::Util::secure_tmpfile();
    $err_file or die "failed to create a temporary file\n";
    close($err_fh);
    $err_file = untaint_file_path($err_file);

    my @cmd = ($convert, '-q', '90', $in_file, $out_file);
    $pid = Mail::SpamAssassin::Util::helper_app_pipe_open(
             *HEIF_CONV, undef, ">$err_file", @cmd);
    $pid or die "$!\n";

    # Drain stdout (we don't need it) so the child can exit.
    my ($inbuf, $nread);
    while ($nread = read(HEIF_CONV, $inbuf, 8192)) { }
    defined $nread or die "error reading from pipe: $!\n";

    $errno = 0;
    close HEIF_CONV or $errno = $!;
    dbg("image: heif-dec [%s] finished: %s",
        $pid, exit_status_str($?, $errno));
  });

  if (defined(fileno(*HEIF_CONV))) {
    kill('TERM', $pid) if $pid;
    close HEIF_CONV or 1;
  }

  Mail::SpamAssassin::PerMsgStatus::leave_helper_run_mode($pms);

  # For an input with more than one image heif-dec leaves the named file
  # empty and writes NAME-1.png, NAME-2.png and so on beside it.
  my @numbered;
  if (defined $out_file) {
    my ($name, $dir) = File::Basename::fileparse($out_file, '.png');
    if (opendir(my $dh, $dir)) {
      @numbered = map { untaint_file_path($dir . $_) }
                  sort grep { index($_, "$name-") == 0 } readdir($dh);
      closedir($dh);
    }
  }

  # Slurp the converted PNG if it was produced: the named file, else the first
  # numbered one.
  my ($png_file) = grep { -s $_ } grep { defined } $out_file, @numbered;
  if (!$err && defined $png_file) {
    if (open(my $pfh, '<', $png_file)) {
      binmode $pfh;
      local $/;
      $png = <$pfh>;
      close($pfh);
    }
  }

  unlink($in_file)  if defined $in_file;
  unlink($out_file) if defined $out_file;
  unlink(@numbered) if @numbered;
  unlink($err_file) if defined $err_file;

  if ($err) {
    if ($timer->timed_out) {
      dbg("image: heif-dec timed out after ${secs}s");
    } else {
      chomp(my $e = $err);
      info("image: heif-dec error: %s", $e);
    }
    return;
  }

  # Return a ref to the converted bytes (handle_image threads it on by ref).
  return (defined $png && length $png) ? \$png : undef;
}

=over 4

=item check_image_text_ratio(MIN_RATIO)

Eval rule: true if the fraction of the message's body text that came from images
is greater than or equal to MIN_RATIO.  The numerator is the number of words
OCR'd from all image parts; the denominator is the total number of words in the
rendered body (which, since OCR text is injected into the body, includes those
image words).  A high fraction means the readable content is mostly text
rendered as a picture -- a classic image-spam evasion.  MIN_RATIO is a fraction
from 0 to 1 and defaults to 0.5.

=cut

sub check_image_text_ratio {
  my ($self, $pms, $body, $min_ratio) = @_;

  my $image_words = $pms->{plugins}{Image}{ocr_word_count} || 0;
  return 0 unless $image_words;

  $min_ratio = 0.5 unless defined $min_ratio && $min_ratio ne '';

  # $body is the rendered body text array passed to every body eval; since
  # handle_image injects the OCR text via set_rendered, it already includes the
  # image words -- so this is the total-body-word denominator.
  my $body_words = 0;
  foreach my $line (@$body) {
    $body_words++ while $line =~ /\S+/g;
  }
  return 0 unless $body_words;

  my $ratio = $image_words / $body_words;
  dbg("image: text ratio %.3f (image_words=%d body_words=%d min=%s)",
      $ratio, $image_words, $body_words, $min_ratio);
  return ($ratio >= $min_ratio) ? 1 : 0;
}

=item check_image_aspect_ratio(MIN_RATIO [, MAX_RATIO [, MIN_PIXELS]])

Eval rule: true if the message contains an image whose aspect ratio falls
between MIN_RATIO and MAX_RATIO inclusive.  The ratio is C<width / height>, so
it is orientation-sensitive: a value E<gt> 1 is landscape, E<lt> 1 is portrait,
and 1 is square.  A 1170x2532 portrait phone screenshot measures 0.462, while
the same image rotated to 2532x1170 measures 2.164 -- the two do not match the
same rule.  Write one rule per orientation when you want both:

  body   PHONE_IMAGE_PORTRAIT   eval:check_image_aspect_ratio('0.43', '0.59', '500000')
  body   PHONE_IMAGE_LANDSCAPE  eval:check_image_aspect_ratio('1.7', '2.3', '500000')
  meta   PHONE_IMAGE  PHONE_IMAGE_PORTRAIT || PHONE_IMAGE_LANDSCAPE

MAX_RATIO defaults to no upper bound.  MIN_PIXELS, if given, requires the
image's area (width * height) to be at least that many pixels, which can be
used to exclude thin spacers, banners, tracking pixels, etc.

Dimensions come from the image header for PNG, GIF, JPEG, WebP and BMP.  Images
whose dimensions cannot be determined (notably HEIF, and truncated or corrupt
headers) are not considered by this rule.

Note that EXIF orientation is not read: a JPEG photo shot in portrait but
stored as landscape with a rotation flag reports its I<stored> dimensions, so
it measures as landscape here.  Screenshots are unaffected (they carry no
rotation flag), but camera photos may land in the opposite orientation from how
they display.

=cut

sub check_image_aspect_ratio {
  my ($self, $pms, $body, $min_ratio, $max_ratio, $min_pixels) = @_;

  return 0 unless defined $min_ratio && $min_ratio ne '';
  my $dims = $pms->{plugins}{Image}{dims};
  return 0 unless $dims && @$dims;

  $max_ratio  = undef if defined $max_ratio  && $max_ratio  eq '';
  $min_pixels = undef if defined $min_pixels && $min_pixels eq '';

  foreach my $d (@$dims) {
    my ($w, $h) = ($d->{w}, $d->{h});
    next unless $w && $h;

    my $area = $w * $h;
    next if defined $min_pixels && $area < $min_pixels;

    # Width over height, so portrait (<1) and landscape (>1) are distinguishable
    # and each needs its own rule.
    my $ratio = $w / $h;
    next if $ratio < $min_ratio;
    next if defined $max_ratio && $ratio > $max_ratio;

    dbg("image: aspect ratio %.3f (%dx%d, %d px) matches %s..%s",
        $ratio, $w, $h, $area, $min_ratio,
        defined $max_ratio ? $max_ratio : 'inf');
    return 1;
  }

  return 0;
}

=item check_image_pixel_count(MIN [, MAX])

Eval rule: true if the sum of the pixel areas (width x height) of all the
message's images is at least MIN and, if MAX is given, at most MAX.  Dimensions
come from the image header for PNG, GIF, JPEG, WebP and BMP; an image whose
dimensions cannot be read (notably HEIF, and truncated or corrupt headers) does
not contribute to the total.  Both bounds are in pixels; MAX defaults to no
upper limit.

=cut

sub check_image_pixel_count {
  my ($self, $pms, $body, $min, $max) = @_;

  # Sum the areas of every image whose dimensions handle_image recorded.  This
  # reuses the same per-message {dims} list that check_image_aspect_ratio reads,
  # so there is one source of image geometry.
  my $dims = $pms->{plugins}{Image}{dims};
  my $pixels = 0;
  $pixels += $_->{w} * $_->{h} for @{$dims || []};

  dbg("image: total pixel count %d (min=%s max=%s)",
      $pixels, defined $min ? $min : '', defined $max ? $max : '');

  return 0 unless $pixels;
  return 0 if defined $min && $min ne '' && $pixels < $min;
  return 0 if defined $max && $max ne '' && $pixels > $max;
  return 1;
}

=item check_image_word_count(MIN [, MAX])

Eval rule: true if the total number of words OCR'd from all the message's images
is at least MIN and, if MAX is given, at most MAX.  This is the same word tally
C<check_image_text_ratio> uses as its numerator, counted once per OCR'd image.
Images that are not OCR'd (tesseract absent, unrecognised format, below the size
gate) contribute no words.  MAX defaults to no upper limit.

=cut

sub check_image_word_count {
  my ($self, $pms, $body, $min, $max) = @_;

  my $words = $pms->{plugins}{Image}{ocr_word_count} || 0;

  dbg("image: total OCR word count %d (min=%s max=%s)",
      $words, defined $min ? $min : '', defined $max ? $max : '');

  return 0 unless $words;
  return 0 if defined $min && $min ne '' && $words < $min;
  return 0 if defined $max && $max ne '' && $words > $max;
  return 1;
}

=item check_image_count(MIN [, MAX])

Eval rule: true if the number of image parts in the message is at least MIN and,
if MAX is given, at most MAX.  Every C<image/*> part the handler decodes is
counted, whether or not its dimensions could be read or its text OCR'd, so this
is a plain count of images rather than of measurable or readable ones.  MAX
defaults to no upper limit.

=cut

sub check_image_count {
  my ($self, $pms, $body, $min, $max) = @_;

  my $count = $pms->{plugins}{Image}{image_count} || 0;

  dbg("image: total image count %d (min=%s max=%s)",
      $count, defined $min ? $min : '', defined $max ? $max : '');

  return 0 unless $count;
  return 0 if defined $min && $min ne '' && $count < $min;
  return 0 if defined $max && $max ne '' && $count > $max;
  return 1;
}

=back

=cut

1;
