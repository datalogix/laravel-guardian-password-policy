<?php

use Datalogix\Guardian\Testing\Concerns\RendersBladeViews;
use Datalogix\Guardian\Testing\Concerns\RendersTallkitViews;
use Datalogix\GuardianPasswordPolicy\Tests\Feature\Framework\Inertia\InertiaTestCase;
use Datalogix\GuardianPasswordPolicy\Tests\TestCase;

// Every folder of Feature but Framework/Inertia: Pest binds a file to one base class only.
pest()->extend(TestCase::class)->in(
    'Feature/*.php',
    'Feature/Actions',
    'Feature/Auth',
    'Feature/Commands',
    'Feature/Framework/Livewire',
    'Feature/Http',
    'Feature/Notifications',
    'Feature/Support',
);
pest()->extend(InertiaTestCase::class)->group('inertia')->in('Feature/Framework/Inertia');
pest()->extend(TestCase::class)->use(RendersTallkitViews::class)->group('tallkit')->in('Tallkit');
pest()->extend(TestCase::class)->use(RendersBladeViews::class)->in('Blade');
